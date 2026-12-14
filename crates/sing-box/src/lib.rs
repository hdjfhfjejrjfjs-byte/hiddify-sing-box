#![forbid(unsafe_code)]

//! Pure-Rust `sing-box` core runtime (`Box`), 4-stage lifecycle orchestrator, atomic `HotReload`
//! engine (`h_box_hotreload.go` parity), Clash REST/WS controller, V2Ray gRPC stats service,
//! persistent `redb` cache store, and background `BoxService` suite.

pub mod cachefile;
pub mod clashapi;
pub mod hotreload;
pub mod services;
pub mod v2rayapi;

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use parking_lot::RwLock;
use sing::ntp::TimeService;
use sing::{CancelToken, Dialer, Logger as SingLogger, Socksaddr};
use sing_box_common::adapter::{
    BoxService, DefaultInterfaceInfo, Endpoint, EndpointManager, Inbound, Lifecycle, Outbound,
    OutboundManager, PlatformHooks, Router, StartStage,
};
use sing_box_common::log::{ContextLogger, ObservableLogFactory};
use sing_box_common::monitoring::MonitoringHub;
use sing_box_dns::DnsRouter;
use sing_box_option::Options;
use sing_box_option::badoption::DomainResolveOptions;
use sing_box_option::constant::{
    TYPE_BALANCER, TYPE_BLOCK, TYPE_BRIDGE, TYPE_DIRECT, TYPE_DNS, TYPE_FALLBACK,
    TYPE_HINVALID_CONFIG, TYPE_SELECTOR, TYPE_URLTEST,
};
use sing_box_option::dns::{DNSOptions, DNSServerSpecific};
use sing_box_option::protocol::{
    DirectOutboundOptions, EndpointSpecific, Inbound as InboundOption, Outbound as OutboundOption,
    OutboundSpecific,
};
use sing_box_protocol::group::HLazyEndpoint;
use sing_box_protocol::outbound_core::DirectOutbound;
use sing_box_protocol::{
    ProtocolContext, build_endpoint_graceful, build_inbound, build_outbound_graceful,
};
use sing_box_route::BoxRouter;
use tokio::sync::Mutex as AsyncMutex;

pub use cachefile::CacheFile;
pub use clashapi::ClashApiServer;
pub use hotreload::{
    HotReloadChanges, HotReloadResult, check_hot_reload, is_tun_changed, plan_hot_reload,
};
pub use v2rayapi::V2RayApiServer;

/// Returns `true` when `type_name` is a utility or group outbound that does not count as a
/// standalone upstream proxy in `box.go`'s all-invalid configuration guard.
fn is_non_proxy_outbound_type(type_name: &str) -> bool {
    matches!(
        type_name,
        TYPE_DIRECT
            | TYPE_BLOCK
            | TYPE_DNS
            | TYPE_BRIDGE
            | TYPE_SELECTOR
            | TYPE_URLTEST
            | TYPE_BALANCER
            | TYPE_FALLBACK
    )
}

fn dns_server_detours(dns: &DNSOptions) -> Vec<String> {
    let mut out = Vec::new();
    for srv in &dns.servers {
        let d = match &srv.specific {
            DNSServerSpecific::Local(o) => o.dialer.detour.as_str(),
            DNSServerSpecific::Udp(o) | DNSServerSpecific::Tcp(o) => o.dialer.detour.as_str(),
            DNSServerSpecific::Tls(o) | DNSServerSpecific::Quic(o) => {
                o.remote.dialer.detour.as_str()
            }
            DNSServerSpecific::Https(o) | DNSServerSpecific::Http3(o) => {
                o.remote_tls.remote.dialer.detour.as_str()
            }
            DNSServerSpecific::Multi(o) => o.dialer.detour.as_str(),
            DNSServerSpecific::Dhcp(o) => o.local.dialer.detour.as_str(),
            DNSServerSpecific::Mdns(o) => o.local.dialer.detour.as_str(),
            DNSServerSpecific::Sdns(o) => o.dialer.detour.as_str(),
            DNSServerSpecific::EndpointBound(o) => o.endpoint.as_str(),
            DNSServerSpecific::Hosts(_)
            | DNSServerSpecific::Group(_)
            | DNSServerSpecific::FakeIp(_) => "",
        };
        if !d.is_empty() && !out.iter().any(|x| x == d) {
            out.push(d.to_string());
        }
    }
    out
}

struct TunMonitorLogger(ContextLogger);

impl sing_tun::Logger for TunMonitorLogger {
    fn debug(&self, msg: &str) {
        self.0.debug(msg);
    }
    fn info(&self, msg: &str) {
        self.0.info(msg);
    }
    fn warn(&self, msg: &str) {
        self.0.warn(msg);
    }
    fn error(&self, msg: &str) {
        self.0.error(msg);
    }
}

#[derive(Default)]
struct RegistryInner {
    outbound_order: Vec<String>,
    outbounds: HashMap<String, Arc<dyn Outbound>>,
    endpoint_order: Vec<String>,
    endpoints: HashMap<String, Arc<dyn Endpoint>>,
    lazy_endpoints: HashMap<String, Arc<HLazyEndpoint>>,
    default_tag: String,
    fallback_direct: Option<Arc<dyn Outbound>>,
    platform_hooks: Option<Arc<dyn PlatformHooks>>,
    default_domain_resolver: Option<DomainResolveOptions>,
    default_interface: String,
    default_mark: u32,
    auto_detect_interface: bool,
    interface_monitor: Option<Arc<dyn sing_tun::DefaultInterfaceMonitor>>,
}

/// Thread-safe runtime registry implementing both `OutboundManager` and `EndpointManager`,
/// supporting live atomic insertion, replacement, removal, and `route.final` default tag updates.
pub struct RuntimeRegistry {
    inner: RwLock<RegistryInner>,
}

pub type RemovedRegistryEntry = (Option<Arc<dyn Outbound>>, Option<Arc<dyn Endpoint>>);

impl RuntimeRegistry {
    pub fn new(default_tag: String) -> Arc<Self> {
        Self::new_with_platform(default_tag, None)
    }

    pub fn new_with_platform(
        default_tag: String,
        platform_hooks: Option<Arc<dyn PlatformHooks>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            inner: RwLock::new(RegistryInner {
                default_tag,
                platform_hooks,
                ..Default::default()
            }),
        })
    }

    pub fn set_route_defaults(
        &self,
        route_opts: &sing_box_option::route::RouteOptions,
        interface_monitor: Option<Arc<dyn sing_tun::DefaultInterfaceMonitor>>,
    ) {
        let mut g = self.inner.write();
        g.default_domain_resolver = route_opts.default_domain_resolver.clone();
        g.default_interface = route_opts.default_interface.clone();
        g.default_mark = route_opts.default_mark.0;
        g.auto_detect_interface = route_opts.auto_detect_interface;
        if interface_monitor.is_some() {
            g.interface_monitor = interface_monitor;
        }
    }

    pub fn set_fallback_direct(&self, direct: Arc<dyn Outbound>) {
        self.inner.write().fallback_direct = Some(direct);
    }

    pub fn set_default_tag(&self, tag: impl Into<String>) {
        self.inner.write().default_tag = tag.into();
    }

    pub fn insert_outbound(&self, tag: String, outbound: Arc<dyn Outbound>) -> Option<Arc<dyn Outbound>> {
        let mut g = self.inner.write();
        // If an endpoint previously occupied this tag, remove it cleanly
        if g.endpoints.remove(&tag).is_some() {
            g.endpoint_order.retain(|t| t != &tag);
            g.lazy_endpoints.remove(&tag);
        }
        let prev = g.outbounds.insert(tag.clone(), outbound);
        if prev.is_none() {
            g.outbound_order.push(tag);
        }
        prev
    }

    pub fn insert_endpoint(
        &self,
        tag: String,
        endpoint: Arc<dyn Endpoint>,
        lazy_handle: Option<Arc<HLazyEndpoint>>,
    ) -> Option<Arc<dyn Endpoint>> {
        let mut g = self.inner.write();
        if g.outbounds.remove(&tag).is_some() {
            g.outbound_order.retain(|t| t != &tag);
        }
        if let Some(lh) = lazy_handle {
            g.lazy_endpoints.insert(tag.clone(), lh);
        } else {
            g.lazy_endpoints.remove(&tag);
        }
        let prev = g.endpoints.insert(tag.clone(), endpoint);
        if prev.is_none() {
            g.endpoint_order.push(tag);
        }
        prev
    }

    pub fn remove_any(&self, tag: &str) -> RemovedRegistryEntry {
        let mut g = self.inner.write();
        let ob = g.outbounds.remove(tag);
        if ob.is_some() {
            g.outbound_order.retain(|t| t != tag);
        }
        let ep = g.endpoints.remove(tag);
        if ep.is_some() {
            g.endpoint_order.retain(|t| t != tag);
            g.lazy_endpoints.remove(tag);
        }
        (ob, ep)
    }

    pub fn hold_lazy_endpoint(&self, tag: &str) {
        if let Some(lh) = self.inner.read().lazy_endpoints.get(tag) {
            lh.hold();
        }
    }
}

impl OutboundManager for RuntimeRegistry {
    fn outbound(&self, tag: &str) -> Option<Arc<dyn Outbound>> {
        let g = self.inner.read();
        if let Some(ob) = g.outbounds.get(tag) {
            return Some(Arc::clone(ob));
        }
        if let Some(ep) = g.endpoints.get(tag) {
            return Some(Arc::clone(ep) as Arc<dyn Outbound>);
        }
        if tag == TYPE_DIRECT {
            return g.fallback_direct.clone();
        }
        None
    }

    fn default_outbound(&self) -> Option<Arc<dyn Outbound>> {
        let g = self.inner.read();
        if !g.default_tag.is_empty() {
            if let Some(ob) = g.outbounds.get(&g.default_tag) {
                return Some(Arc::clone(ob));
            }
            if let Some(ep) = g.endpoints.get(&g.default_tag) {
                return Some(Arc::clone(ep) as Arc<dyn Outbound>);
            }
        }
        for t in &g.outbound_order {
            if let Some(ob) = g.outbounds.get(t) {
                return Some(Arc::clone(ob));
            }
        }
        for t in &g.endpoint_order {
            if let Some(ep) = g.endpoints.get(t) {
                return Some(Arc::clone(ep) as Arc<dyn Outbound>);
            }
        }
        g.fallback_direct.clone()
    }

    fn outbounds(&self) -> Vec<Arc<dyn Outbound>> {
        let g = self.inner.read();
        let mut list = Vec::with_capacity(g.outbound_order.len() + g.endpoint_order.len());
        for t in &g.outbound_order {
            if let Some(ob) = g.outbounds.get(t) {
                list.push(Arc::clone(ob));
            }
        }
        for t in &g.endpoint_order {
            if let Some(ep) = g.endpoints.get(t) {
                list.push(Arc::clone(ep) as Arc<dyn Outbound>);
            }
        }
        if list.is_empty() {
            if let Some(ref fb) = g.fallback_direct {
                list.push(Arc::clone(fb));
            }
        }
        list
    }

    fn platform_hooks(&self) -> Option<Arc<dyn PlatformHooks>> {
        self.inner.read().platform_hooks.clone()
    }

    fn default_domain_resolver(&self) -> Option<DomainResolveOptions> {
        self.inner.read().default_domain_resolver.clone()
    }

    fn default_interface_bind(&self) -> Option<DefaultInterfaceInfo> {
        let g = self.inner.read();
        if !g.default_interface.is_empty() {
            return Some(DefaultInterfaceInfo {
                name: g.default_interface.clone(),
                index: None,
                is_expensive: false,
                is_constrained: false,
            });
        }
        if g.auto_detect_interface {
            if let Some(ref mon) = g.interface_monitor {
                if let Some(iface) = mon.default_interface() {
                    return Some(DefaultInterfaceInfo {
                        name: iface.name,
                        index: (iface.index > 0).then_some(iface.index),
                        is_expensive: false,
                        is_constrained: false,
                    });
                }
            }
        }
        None
    }

    fn default_routing_mark(&self) -> u32 {
        self.inner.read().default_mark
    }
}

impl EndpointManager for RuntimeRegistry {
    fn endpoint(&self, tag: &str) -> Option<Arc<dyn Endpoint>> {
        self.inner.read().endpoints.get(tag).cloned()
    }

    fn endpoints(&self) -> Vec<Arc<dyn Endpoint>> {
        let g = self.inner.read();
        g.endpoint_order
            .iter()
            .filter_map(|t| g.endpoints.get(t).cloned())
            .collect()
    }
}

struct ActiveInboundEntry {
    tag: String,
    inbound: Arc<dyn Inbound>,
}

/// Pure-Rust `sing-box` instance (`box.Box` + `h_box_hotreload.go`).
pub struct Box {
    running_options: RwLock<Options>,
    reload_lock: AsyncMutex<()>,
    registry: Arc<RuntimeRegistry>,
    dns_router: Arc<DnsRouter>,
    router: Arc<BoxRouter>,
    monitoring: Arc<MonitoringHub>,
    log_factory: Arc<ObservableLogFactory>,
    cache_file: Option<Arc<CacheFile>>,
    clash_api: Option<Arc<ClashApiServer>>,
    v2ray_api: Option<Arc<V2RayApiServer>>,
    ntp_service: Option<Arc<TimeService>>,
    network_monitor: Option<Arc<dyn sing_tun::NetworkUpdateMonitor>>,
    interface_monitor: Option<Arc<dyn sing_tun::DefaultInterfaceMonitor>>,
    inbounds: RwLock<Vec<ActiveInboundEntry>>,
    services: RwLock<Vec<Arc<dyn BoxService>>>,
    protocol_ctx: ProtocolContext,
    cancel: CancelToken,
    pre_started: AtomicBool,
    started: AtomicBool,
    closed: AtomicBool,
}

impl Box {
    /// Constructs a full `Box` instance from `Options` without opening network listeners yet.
    pub fn new(options: Options) -> Result<Self, String> {
        Self::new_with_platform(options, None)
    }

    /// Constructs a full `Box` instance wired to optional host `PlatformHooks` (Android VpnService /
    /// Apple NetworkExtension TUN fd, socket protection, default upstream interface, and process owner).
    pub fn new_with_platform(
        mut options: Options,
        platform_hooks: Option<Arc<dyn PlatformHooks>>,
    ) -> Result<Self, String> {
        // Normalize legacy `tls_fragment` fields across all outbounds
        for ob in &mut options.outbounds {
            ob.migrate_tls_fragment();
        }

        // Enforce `box.go` graceful `hinvalid` check: fail only when there is at least one real
        // proxy outbound/endpoint AND every single real proxy outbound/endpoint is `hinvalid`.
        Self::validate_not_all_hinvalid(&options)?;
        sing_box_common::tls::apply_certificate_options(options.certificate.as_ref())?;

        let log_factory = ObservableLogFactory::from_options(options.log.as_ref())
            .map_err(|e| format!("init logger: {e}"))?;

        let unified_delay = options
            .experimental
            .as_ref()
            .and_then(|e| e.unified_delay.as_ref())
            .is_some_and(|u| u.enabled);
        let monitoring_opts = options
            .experimental
            .as_ref()
            .and_then(|e| e.monitoring.as_ref());
        let monitoring = MonitoringHub::new(monitoring_opts, unified_delay);

        let cache_file = match options
            .experimental
            .as_ref()
            .and_then(|e| e.cache_file.as_ref())
        {
            Some(cf_opts) if cf_opts.enabled => {
                Some(CacheFile::open(cf_opts).map_err(|e| format!("open cache_file: {e}"))?)
            }
            _ => None,
        };

        let route_opts = options.route.clone().unwrap_or_default();
        let dns_opts = options.dns.clone().unwrap_or_default();

        let use_native_interface_monitor = route_opts.auto_detect_interface
            && platform_hooks
                .as_ref()
                .is_none_or(|h| !h.under_network_extension() && !h.use_protect_socket());
        let (network_monitor, interface_monitor) = if use_native_interface_monitor {
            let mon_logger: Arc<dyn sing_tun::Logger> =
                Arc::new(TunMonitorLogger(log_factory.logger("interface-monitor")));
            match sing_tun::new_network_update_monitor(Arc::clone(&mon_logger)) {
                Ok(net_mon) => match sing_tun::new_default_interface_monitor(
                    Arc::clone(&net_mon),
                    mon_logger,
                    sing_tun::DefaultInterfaceMonitorOptions {
                        override_android_vpn: route_opts.override_android_vpn,
                        under_network_extension: false,
                        ..Default::default()
                    },
                ) {
                    Ok(def_mon) => (Some(net_mon), Some(def_mon)),
                    Err(e) => {
                        log_factory
                            .logger("router")
                            .warn(format!("init default interface monitor failed: {e}"));
                        (None, None)
                    }
                },
                Err(e) => {
                    log_factory
                        .logger("router")
                        .warn(format!("init network update monitor failed: {e}"));
                    (None, None)
                }
            }
        } else {
            (None, None)
        };

        let registry = RuntimeRegistry::new_with_platform(
            route_opts.final_outbound.clone(),
            platform_hooks,
        );
        registry.set_route_defaults(&route_opts, interface_monitor.clone());
        let ob_mgr: Arc<dyn OutboundManager> = Arc::clone(&registry) as Arc<dyn OutboundManager>;
        let ep_mgr: Arc<dyn EndpointManager> = Arc::clone(&registry) as Arc<dyn EndpointManager>;

        let dns_router = DnsRouter::from_options(
            &dns_opts,
            Some(Arc::clone(&ob_mgr)),
            Some(Arc::clone(&monitoring)),
            log_factory.logger("dns"),
        )?;

        let router = BoxRouter::from_options(
            &route_opts,
            Arc::clone(&ob_mgr),
            Some(Arc::clone(&ep_mgr)),
            Arc::clone(&dns_router),
            Some(Arc::clone(&monitoring)),
            log_factory.logger("router"),
        )?;

        let protocol_ctx = ProtocolContext {
            outbound_manager: Arc::clone(&ob_mgr),
            endpoint_manager: Some(Arc::clone(&ep_mgr)),
            dns_router: Arc::clone(&dns_router),
            router: Arc::clone(&router) as Arc<dyn Router>,
            monitoring: Arc::clone(&monitoring),
            interface_monitor: interface_monitor.clone(),
            warp_store: cache_file
                .as_ref()
                .map(|c| Arc::clone(c) as Arc<dyn sing_box_common::adapter::WarpProfileStore>),
            logger: log_factory.logger("protocol"),
        };

        let fallback_direct = DirectOutbound::from_options(
            TYPE_DIRECT.to_string(),
            &DirectOutboundOptions::default(),
            &protocol_ctx,
        )?;
        registry.set_fallback_direct(fallback_direct);

        // Build endpoints (graceful fallback to `HInvalidEndpoint` on bad individual configs)
        for (idx, ep_opt) in options.endpoints.iter().enumerate() {
            let tag = if ep_opt.tag.is_empty() {
                format!("endpoint-{idx}")
            } else {
                ep_opt.tag.clone()
            };
            let mut tagged = ep_opt.clone();
            tagged.tag = tag.clone();
            let (ep, lazy_handle) = build_endpoint_graceful(&tagged, &protocol_ctx);
            monitoring.register_outbound_tag(&tag);
            registry.insert_endpoint(tag, ep, lazy_handle);
        }

        // Build outbounds (graceful fallback to `HInvalidOutbound` on bad individual configs)
        for (idx, ob_opt) in options.outbounds.iter().enumerate() {
            let tag = if ob_opt.tag.is_empty() {
                format!("outbound-{idx}")
            } else {
                ob_opt.tag.clone()
            };
            let mut tagged = ob_opt.clone();
            tagged.tag = tag.clone();
            let ob = build_outbound_graceful(&tagged, &protocol_ctx);
            monitoring.register_outbound_tag(&tag);
            registry.insert_outbound(tag, ob);
        }

        // Pin (`HoldEndpoint`) any lazy endpoint referenced by a DNS server's `detour` or `route.final`
        for detour_tag in dns_server_detours(&dns_opts) {
            registry.hold_lazy_endpoint(&detour_tag);
        }
        if !route_opts.final_outbound.is_empty() {
            registry.hold_lazy_endpoint(&route_opts.final_outbound);
        }

        // Restore persisted Clash mode, SelectorOutbound choices, and optional DNS cache from `CacheFile`
        if let Some(ref cf) = cache_file {
            if cf.store_dns_enabled() {
                let rows = cf.load_all_dns_cache();
                let restored = dns_router.client().import_persisted_entries(&rows);
                if restored > 0 {
                    log_factory
                        .logger("dns")
                        .info(format!("restored {restored} persisted DNS cache entries"));
                }
            } else {
                let _ = cf.clear_dns_cache();
            }
            if let Some(saved_mode) = cf.load_mode() {
                if !saved_mode.is_empty() {
                    router.set_clash_mode(saved_mode);
                }
            }
            for ob in registry.outbounds() {
                if ob.outbound_type() == TYPE_SELECTOR {
                    if let (Some(grp), Some(saved_sel)) =
                        (ob.as_group(), cf.load_selected(ob.tag()))
                    {
                        let _ = grp.select_outbound(&saved_sel);
                    }
                }
            }
        } else if let Some(clash_opts) = options
            .experimental
            .as_ref()
            .and_then(|e| e.clash_api.as_ref())
        {
            if !clash_opts.default_mode.is_empty() {
                router.set_clash_mode(&clash_opts.default_mode);
            }
        }

        // Build Inbounds
        let mut active_inbounds = Vec::with_capacity(options.inbounds.len());
        for (idx, in_opt) in options.inbounds.iter().enumerate() {
            let tag = if in_opt.tag.is_empty() {
                format!("inbound-{idx}")
            } else {
                in_opt.tag.clone()
            };
            let mut tagged = in_opt.clone();
            tagged.tag = tag.clone();
            let inbound = build_inbound(&tagged, &protocol_ctx)?;
            active_inbounds.push(ActiveInboundEntry { tag, inbound });
        }

        // Build background Services (`derp`, `resolved`, `oom-killer`, `api`, `ssm-api`, ...)
        let conn_mgr = Arc::clone(router.connection_manager());
        let mut active_services = Vec::with_capacity(options.services.len());
        for (idx, svc_opt) in options.services.iter().enumerate() {
            let tag = if svc_opt.tag.is_empty() {
                format!("{}-{idx}", svc_opt.service_type)
            } else {
                svc_opt.tag.clone()
            };
            let mut tagged = svc_opt.clone();
            tagged.tag = tag.clone();
            let svc = services::build_box_service(
                &tagged,
                &dns_router,
                &ob_mgr,
                &conn_mgr,
                log_factory.logger(format!("service/{tag}")),
            )?;
            active_services.push(svc);
        }

        let clash_api = options
            .experimental
            .as_ref()
            .and_then(|e| e.clash_api.as_ref())
            .and_then(|c| {
                ClashApiServer::new(
                    c,
                    Arc::clone(&ob_mgr),
                    Arc::clone(&router),
                    Arc::clone(&monitoring),
                    Arc::clone(&log_factory),
                    cache_file.clone(),
                )
            });

        let v2ray_api = options
            .experimental
            .as_ref()
            .and_then(|e| e.v2ray_api.as_ref())
            .and_then(|v| V2RayApiServer::new(v, Arc::clone(&conn_mgr)));

        let ntp_service = options
            .ntp
            .as_ref()
            .filter(|n| n.enabled && !n.server.server.is_empty())
            .map(|_| TimeService::new());

        Ok(Self {
            running_options: RwLock::new(options),
            reload_lock: AsyncMutex::new(()),
            registry,
            dns_router,
            router,
            monitoring,
            log_factory,
            cache_file,
            clash_api,
            v2ray_api,
            ntp_service,
            network_monitor,
            interface_monitor,
            inbounds: RwLock::new(active_inbounds),
            services: RwLock::new(active_services),
            protocol_ctx,
            cancel: CancelToken::new(),
            pre_started: AtomicBool::new(false),
            started: AtomicBool::new(false),
            closed: AtomicBool::new(false),
        })
    }

    fn validate_not_all_hinvalid(options: &Options) -> Result<(), String> {
        let mut real_count = 0usize;
        let mut invalid_errors: Vec<String> = Vec::new();

        for ob in &options.outbounds {
            if is_non_proxy_outbound_type(&ob.outbound_type) {
                continue;
            }
            real_count += 1;
            if ob.outbound_type == TYPE_HINVALID_CONFIG {
                if let OutboundSpecific::HInvalid(ref h) = ob.specific {
                    invalid_errors.push(format!("outbound[{}]: {}", ob.tag, h.err));
                } else {
                    invalid_errors.push(format!("outbound[{}]: invalid config", ob.tag));
                }
            }
        }

        for ep in &options.endpoints {
            real_count += 1;
            if ep.endpoint_type == TYPE_HINVALID_CONFIG {
                if let EndpointSpecific::HInvalid(ref h) = ep.specific {
                    invalid_errors.push(format!("endpoint[{}]: {}", ep.tag, h.err));
                } else {
                    invalid_errors.push(format!("endpoint[{}]: invalid config", ep.tag));
                }
            }
        }

        if real_count > 0 && invalid_errors.len() == real_count {
            return Err(format!(
                "all {real_count} proxy outbounds/endpoints are invalid: {}",
                invalid_errors.join("; ")
            ));
        }
        Ok(())
    }

    /// Runs `StartStage::Initialize` and `StartStage::Start` on core managers (`PreStart` parity
    /// used by mobile `libbox` before TUN file descriptor activation).
    pub async fn pre_start(&self) -> Result<(), String> {
        if self.pre_started.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        self.start_interface_monitors();
        for stage in [StartStage::Initialize, StartStage::Start] {
            self.run_stage_core(stage).await?;
        }
        Ok(())
    }

    fn start_interface_monitors(&self) {
        if let Some(ref net_mon) = self.network_monitor {
            if let Err(e) = net_mon.start() {
                self.log_factory
                    .logger("router")
                    .warn(format!("start network update monitor: {e}"));
            }
        }
        if let Some(ref def_mon) = self.interface_monitor {
            if let Err(e) = def_mon.start() {
                self.log_factory
                    .logger("router")
                    .warn(format!("start default interface monitor: {e}"));
            }
        }
    }

    /// Runs full 4-stage startup across endpoints, outbounds, router, services, APIs, NTP, and inbounds.
    pub async fn start(&self) -> Result<(), String> {
        if self.started.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        if !self.pre_started.swap(true, Ordering::AcqRel) {
            self.start_interface_monitors();
            for stage in [StartStage::Initialize, StartStage::Start] {
                self.run_stage_core(stage).await?;
            }
        }

        if let Some(ref clash) = self.clash_api {
            clash
                .start()
                .await
                .map_err(|e| format!("start clash_api: {e}"))?;
        }
        if let Some(ref v2ray) = self.v2ray_api {
            v2ray
                .start()
                .await
                .map_err(|e| format!("start v2ray_api: {e}"))?;
        }

        // Start inbounds (`Initialize` + `Start`)
        let inbounds_snapshot: Vec<Arc<dyn Inbound>> = self
            .inbounds
            .read()
            .iter()
            .map(|e| Arc::clone(&e.inbound))
            .collect();
        for stage in [StartStage::Initialize, StartStage::Start] {
            for ib in &inbounds_snapshot {
                ib.start_stage(stage, &self.cancel)
                    .await
                    .map_err(|e| format!("inbound[{}] {stage}: {e}", ib.tag()))?;
            }
        }

        // Run `PostStart` + `Started` across all components
        for stage in [StartStage::PostStart, StartStage::Started] {
            self.run_stage_core(stage).await?;
            for ib in &inbounds_snapshot {
                ib.start_stage(stage, &self.cancel)
                    .await
                    .map_err(|e| format!("inbound[{}] {stage}: {e}", ib.tag()))?;
            }
        }

        // Start optional SNTP background clock sync (`sing::ntp::TimeService`)
        if let Some(ref ntp_svc) = self.ntp_service {
            let ntp_opts = self.running_options.read().ntp.clone();
            if let Some(n) = ntp_opts {
                let port = if n.server.server_port == 0 {
                    123
                } else {
                    n.server.server_port
                };
                let mut server_addr = Socksaddr::parse(&n.server.server);
                server_addr.port = port;
                let dialer: Arc<dyn Dialer> = if !n.dialer.detour.is_empty() {
                    self.registry
                        .outbound(&n.dialer.detour)
                        .map(|o| o as Arc<dyn Dialer>)
                        .unwrap_or_else(|| Arc::new(sing::SystemDialer::default()))
                } else {
                    self.protocol_ctx
                        .default_dialer()
                        .unwrap_or_else(|| Arc::new(sing::SystemDialer::default()))
                };
                let interval = n
                    .interval
                    .as_duration()
                    .unwrap_or_else(|| Duration::from_secs(1800));
                let logger: Arc<dyn SingLogger> = Arc::new(self.log_factory.logger("ntp"));
                ntp_svc.start_polling(dialer, server_addr, interval, logger);
            }
        }

        self.sync_monitoring_group_members();

        // Periodically flush dirty DNS cache entries to `CacheFile` when `store_dns` is enabled.
        if let Some(ref cf) = self.cache_file {
            let cf_clone = Arc::clone(cf);
            let dns_client = Arc::clone(self.dns_router.client());
            let cancel = self.cancel.clone();
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_secs(60));
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                tick.tick().await;
                loop {
                    tokio::select! {
                        _ = cancel.cancelled() => break,
                        _ = tick.tick() => {
                            if cf_clone.store_dns_enabled() && dns_client.take_dirty() {
                                let entries = dns_client.export_persisted_entries();
                                let cf_io = Arc::clone(&cf_clone);
                                let _ = tokio::task::spawn_blocking(move || {
                                    let _ = cf_io.replace_all_dns_cache(&entries);
                                }).await;
                            }
                        }
                    }
                }
            });
        }

        self.log_factory
            .logger("box")
            .info("sing-box started (100% pure Rust)");
        Ok(())
    }

    fn sync_monitoring_group_members(&self) {
        let mut members = std::collections::HashSet::new();
        for ob in self.registry.outbounds() {
            if let Some(grp) = ob.as_group() {
                for m in grp.all_members() {
                    members.insert(m);
                }
            }
        }
        self.monitoring.set_named_group_members(members);
    }

    async fn run_stage_core(&self, stage: StartStage) -> Result<(), String> {
        let eps = self.registry.endpoints();
        for ep in eps {
            ep.start_stage(stage, &self.cancel)
                .await
                .map_err(|e| format!("endpoint[{}] {stage}: {e}", ep.tag()))?;
        }
        let obs = self.registry.outbounds();
        for ob in obs {
            // Skip endpoints already stepped above
            if self.registry.endpoint(ob.tag()).is_some() {
                continue;
            }
            ob.start_stage(stage, &self.cancel)
                .await
                .map_err(|e| format!("outbound[{}] {stage}: {e}", ob.tag()))?;
        }
        self.router
            .start_stage(stage, &self.cancel)
            .await
            .map_err(|e| format!("router {stage}: {e}"))?;
        let svcs: Vec<Arc<dyn BoxService>> = self.services.read().clone();
        for svc in svcs {
            svc.start_stage(stage, &self.cancel)
                .await
                .map_err(|e| format!("service[{}] {stage}: {e}", svc.tag()))?;
        }
        Ok(())
    }

    /// Gracefully stops all listeners, services, APIs, active connections, outbounds, and endpoints.
    pub async fn close(&self) -> Result<(), String> {
        if self.closed.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        self.cancel.cancel();

        if let Some(ref clash) = self.clash_api {
            clash.close().await;
        }
        if let Some(ref v2ray) = self.v2ray_api {
            v2ray.close().await;
        }
        if let Some(ref ntp) = self.ntp_service {
            ntp.close();
        }

        let inbounds_to_close: Vec<Arc<dyn Inbound>> = self
            .inbounds
            .write()
            .drain(..)
            .map(|e| e.inbound)
            .collect();
        for ib in inbounds_to_close {
            let _ = ib.close().await;
        }

        let svcs_to_close: Vec<Arc<dyn BoxService>> = self.services.write().drain(..).collect();
        for svc in svcs_to_close {
            let _ = svc.close().await;
        }

        let _ = self.router.close().await;

        if let Some(ref def_mon) = self.interface_monitor {
            let _ = def_mon.close();
        }
        if let Some(ref net_mon) = self.network_monitor {
            let _ = net_mon.close();
        }

        for ob in self.registry.outbounds() {
            let _ = ob.close().await;
        }
        if let Some(ref cf) = self.cache_file {
            if cf.store_dns_enabled() {
                let entries = self.dns_router.client().export_persisted_entries();
                let _ = cf.replace_all_dns_cache(&entries);
            }
            cf.close();
        }
        Ok(())
    }

    /// Checks whether `new_options` can be applied via `hot_reload` without a full `Box` restart.
    pub fn check_hot_reload(&self, new_options: &Options) -> Result<(), String> {
        let current = self.running_options.read().clone();
        check_hot_reload(&current, new_options)
    }

    /// Checks whether any TUN inbound was added, removed, or modified relative to the running config.
    pub fn is_tun_changed(&self, new_options: &Options) -> Result<bool, String> {
        let current = self.running_options.read().clone();
        is_tun_changed(&current, new_options)
    }

    /// Applies `new_options` live without restarting unchanged components (`h_box_hotreload.go` parity).
    pub async fn hot_reload(&self, new_options: &Options) -> Result<(), String> {
        let _ = self.hot_reload_with_result(new_options).await?;
        Ok(())
    }

    /// Applies `new_options` live and returns the detailed `HotReloadResult` diff.
    pub async fn hot_reload_with_result(
        &self,
        raw_new_options: &Options,
    ) -> Result<HotReloadResult, String> {
        if self.closed.load(Ordering::Acquire) {
            return Err("sing-box instance is closed".into());
        }
        let _guard = self.reload_lock.lock().await;

        let mut new_options = raw_new_options.clone();
        for ob in &mut new_options.outbounds {
            ob.migrate_tls_fragment();
        }
        Self::validate_not_all_hinvalid(&new_options)?;

        let current = self.running_options.read().clone();
        let plan = plan_hot_reload(&current, &new_options)?;
        sing_box_common::tls::apply_certificate_options(new_options.certificate.as_ref())?;

        // 1. Apply dynamic log level and optional DNS disk persistence toggle immediately
        if plan.result.log_level {
            self.log_factory.set_level(plan.log_level);
        }
        if let Some(ref cf) = self.cache_file {
            let new_store_dns = new_options
                .experimental
                .as_ref()
                .and_then(|e| e.cache_file.as_ref())
                .is_some_and(|c| c.store_dns);
            if cf.store_dns_enabled() != new_store_dns {
                cf.set_store_dns(new_store_dns);
                let cf_io = Arc::clone(cf);
                if new_store_dns {
                    let entries = self.dns_router.client().export_persisted_entries();
                    let _ = tokio::task::spawn_blocking(move || {
                        let _ = cf_io.replace_all_dns_cache(&entries);
                    })
                    .await;
                } else {
                    let _ = tokio::task::spawn_blocking(move || {
                        let _ = cf_io.clear_dns_cache();
                    })
                    .await;
                }
            }
        }

        // Fast path when only `log_level` (or nothing) changed
        if plan.result.is_empty() {
            *self.running_options.write() = new_options;
            return Ok(plan.result);
        }

        // 2. Save current selection of any `SelectorOutbound` being recreated
        let mut saved_selections: HashMap<String, String> = HashMap::new();
        for tag in &plan.outbounds.order {
            if let Some(existing) = self.registry.outbound(tag) {
                if existing.outbound_type() == TYPE_SELECTOR {
                    if let Some(grp) = existing.as_group() {
                        let now = grp.now_selected();
                        if !now.is_empty() {
                            saved_selections.insert(tag.clone(), now);
                        }
                    }
                }
            }
        }

        // Index new outbounds & endpoints by tag
        let new_ob_map: HashMap<String, &OutboundOption> = new_options
            .outbounds
            .iter()
            .filter(|o| !o.tag.is_empty())
            .map(|o| (o.tag.clone(), o))
            .collect();
        let new_ep_map: HashMap<String, &sing_box_option::protocol::Endpoint> = new_options
            .endpoints
            .iter()
            .filter(|e| !e.tag.is_empty())
            .map(|e| (e.tag.clone(), e))
            .collect();

        // 3. Recreate dirty & newly created outbounds/endpoints in topological dependency order
        let new_dns = new_options.dns.clone().unwrap_or_default();
        let mut held_detours = dns_server_detours(&new_dns);
        if let Some(ref r) = new_options.route {
            if !r.final_outbound.is_empty() && !held_detours.contains(&r.final_outbound) {
                held_detours.push(r.final_outbound.clone());
            }
        }

        for tag in &plan.outbounds.order {
            if let Some(ep_opt) = new_ep_map.get(tag) {
                let (ep, lazy_handle) = build_endpoint_graceful(ep_opt, &self.protocol_ctx);
                if let Some(ref lh) = lazy_handle {
                    if held_detours.iter().any(|d| d == tag) {
                        lh.hold();
                    }
                }
                for stage in StartStage::ALL {
                    ep.start_stage(stage, &self.cancel)
                        .await
                        .map_err(|e| format!("hot-reload endpoint[{tag}] {stage}: {e}"))?;
                }
                let prev = self.registry.insert_endpoint(tag.clone(), ep, lazy_handle);
                self.monitoring.mark_replaced_from_cache(tag);
                if let Some(old_ep) = prev {
                    let _ = old_ep.close().await;
                }
            } else if let Some(ob_opt) = new_ob_map.get(tag) {
                let ob = build_outbound_graceful(ob_opt, &self.protocol_ctx);
                for stage in StartStage::ALL {
                    ob.start_stage(stage, &self.cancel)
                        .await
                        .map_err(|e| format!("hot-reload outbound[{tag}] {stage}: {e}"))?;
                }
                let prev = self.registry.insert_outbound(tag.clone(), ob);
                self.monitoring.mark_replaced_from_cache(tag);
                if let Some(old_ob) = prev {
                    let _ = old_ob.close().await;
                }
            }
        }

        // 4. Reload DNS router and Route rules / `final` tags
        let new_route = new_options.route.clone().unwrap_or_default();
        self.registry.set_route_defaults(&new_route, None);
        if plan.result.route_final {
            self.registry
                .set_default_tag(new_route.final_outbound.clone());
        }
        let old_dns = current.dns.clone().unwrap_or_default();
        if !plan.result.dns_servers.is_empty()
            || plan.result.dns_final
            || old_dns.client != new_dns.client
        {
            let ob_mgr: Arc<dyn OutboundManager> =
                Arc::clone(&self.registry) as Arc<dyn OutboundManager>;
            self.dns_router.hot_reload(&new_dns, Some(ob_mgr))?;
        } else if plan.result.dns_rules {
            self.dns_router
                .hot_reload_rules_only(&new_dns, &old_dns.rules)?;
        }
        if plan.result.route_rules || plan.result.route_final {
            self.router.hot_reload(&new_route)?;
        }
        if plan.result.route_final
            || plan.result.route_rules
            || !plan.result.outbounds.removed.is_empty()
            || !plan.result.outbounds.replaced.is_empty()
        {
            let mut invalid_outbounds: Vec<String> = Vec::with_capacity(
                plan.result.outbounds.removed.len() + plan.result.outbounds.replaced.len(),
            );
            invalid_outbounds.extend(plan.result.outbounds.removed.iter().cloned());
            invalid_outbounds.extend(plan.result.outbounds.replaced.iter().cloned());
            self.router
                .close_connections_affected_by_reload(&invalid_outbounds);
        }

        // 5. Remove deleted outbounds/endpoints after route & DNS switch away from them
        for removed_tag in &plan.result.outbounds.removed {
            let (old_ob, old_ep) = self.registry.remove_any(removed_tag);
            self.monitoring.remove_history(removed_tag);
            if let Some(ob) = old_ob {
                let _ = ob.close().await;
            }
            if let Some(ep) = old_ep {
                let _ = ep.close().await;
            }
        }

        // 6. Close removed AND replaced inbounds BEFORE creating/starting new ones so unchanged
        //    listen ports rebind immediately without `address already in use`.
        if !plan.result.inbounds.is_empty() {
            let mut to_close_tags: Vec<String> = Vec::new();
            to_close_tags.extend(plan.result.inbounds.removed.iter().cloned());
            to_close_tags.extend(plan.result.inbounds.replaced.iter().cloned());

            let closed_entries: Vec<Arc<dyn Inbound>> = {
                let mut guard = self.inbounds.write();
                let mut extracted = Vec::new();
                let mut i = 0;
                while i < guard.len() {
                    if to_close_tags.iter().any(|t| t == &guard[i].tag) {
                        extracted.push(guard.remove(i).inbound);
                    } else {
                        i += 1;
                    }
                }
                extracted
            };
            for old_ib in closed_entries {
                let _ = old_ib.close().await;
            }

            let new_ib_map: HashMap<String, &InboundOption> = new_options
                .inbounds
                .iter()
                .filter(|i| !i.tag.is_empty())
                .map(|i| (i.tag.clone(), i))
                .collect();

            for tag in &plan.inbounds.order {
                if let Some(ib_opt) = new_ib_map.get(tag) {
                    let ib = build_inbound(ib_opt, &self.protocol_ctx)?;
                    for stage in StartStage::ALL {
                        ib.start_stage(stage, &self.cancel)
                            .await
                            .map_err(|e| format!("hot-reload inbound[{tag}] {stage}: {e}"))?;
                    }
                    self.inbounds.write().push(ActiveInboundEntry {
                        tag: tag.clone(),
                        inbound: ib,
                    });
                }
            }
        }

        // 7. Restore saved `SelectorOutbound` selections & update `keep_top`
        for (sel_tag, chosen) in saved_selections {
            if let Some(ob) = self.registry.outbound(&sel_tag) {
                if let Some(grp) = ob.as_group() {
                    let _ = grp.select_outbound(&chosen);
                }
            }
        }

        if plan.result.monitoring_schedule {
            let sched = hotreload::monitoring_schedule_options(&new_options);
            self.monitoring.set_schedule(&sched);
        }
        if plan.result.keep_top {
            self.monitoring
                .update_keep_top(hotreload::keep_top_options(&new_options));
        }
        self.sync_monitoring_group_members();

        *self.running_options.write() = new_options;
        self.monitoring.signal_change("");
        self.log_factory.logger("box").info(format!(
            "hot-reload complete: outbounds({}), dns({}), inbounds({})",
            plan.result.outbounds.summary(),
            plan.result.dns_servers.summary(),
            plan.result.inbounds.summary()
        ));
        Ok(plan.result)
    }

    pub fn running_options(&self) -> Options {
        self.running_options.read().clone()
    }

    pub fn router(&self) -> &Arc<BoxRouter> {
        &self.router
    }

    pub fn dns_router(&self) -> &Arc<DnsRouter> {
        &self.dns_router
    }

    pub fn outbound_manager(&self) -> Arc<dyn OutboundManager> {
        Arc::clone(&self.registry) as Arc<dyn OutboundManager>
    }

    pub fn endpoint_manager(&self) -> Arc<dyn EndpointManager> {
        Arc::clone(&self.registry) as Arc<dyn EndpointManager>
    }

    pub fn monitoring(&self) -> &Arc<MonitoringHub> {
        &self.monitoring
    }

    pub fn log_factory(&self) -> &Arc<ObservableLogFactory> {
        &self.log_factory
    }

    pub fn cache_file(&self) -> Option<&Arc<CacheFile>> {
        self.cache_file.as_ref()
    }

    pub fn clash_api(&self) -> Option<&Arc<ClashApiServer>> {
        self.clash_api.as_ref()
    }

    pub fn v2ray_api(&self) -> Option<&Arc<V2RayApiServer>> {
        self.v2ray_api.as_ref()
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};
    use hyper::Request;
    use hyper_util::rt::TokioIo;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    use super::*;

    async fn free_port() -> u16 {
        TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    async fn socks5_roundtrip(socks_addr: SocketAddr, target: SocketAddr, msg: &[u8]) -> Vec<u8> {
        let mut s = TcpStream::connect(socks_addr).await.unwrap();
        // Greeting: VER=5, NMETHODS=1, NOAUTH=0
        s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut greet_resp = [0u8; 2];
        s.read_exact(&mut greet_resp).await.unwrap();
        assert_eq!(greet_resp, [0x05, 0x00]);

        // CONNECT IPv4
        let mut req = vec![0x05, 0x01, 0x00, 0x01];
        let std::net::IpAddr::V4(ip4) = target.ip() else {
            panic!("expected v4");
        };
        req.extend_from_slice(&ip4.octets());
        req.extend_from_slice(&target.port().to_be_bytes());
        s.write_all(&req).await.unwrap();

        let mut rep = [0u8; 10];
        s.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0x00, "SOCKS5 CONNECT failed");

        s.write_all(msg).await.unwrap();
        let mut out = vec![0u8; msg.len()];
        s.read_exact(&mut out).await.unwrap();
        out
    }

    async fn http_json_request(
        addr: SocketAddr,
        method: &str,
        path: &str,
        body: Option<&str>,
    ) -> (u16, serde_json::Value) {
        let tcp = TcpStream::connect(addr).await.unwrap();
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let payload = body.unwrap_or("").as_bytes().to_vec();
        let req = Request::builder()
            .method(method)
            .uri(path)
            .header("Host", "127.0.0.1")
            .header("Content-Type", "application/json")
            .body(Full::new(Bytes::from(payload)))
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        let code = resp.status().as_u16();
        let raw = resp.into_body().collect().await.unwrap().to_bytes();
        let val = if raw.is_empty() {
            serde_json::Value::Null
        } else {
            serde_json::from_slice(&raw).unwrap_or(serde_json::Value::Null)
        };
        (code, val)
    }

    #[tokio::test]
    async fn test_h_box_e2e_traffic_hot_reload_port_reuse_and_selector_preservation() {
        // 1. Spawn local echo target server
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut c, _)) = echo_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    while let Ok(n) = c.read(&mut buf).await {
                        if n == 0 || c.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let socks_port = free_port().await;
        let clash_port = free_port().await;

        let cfg_v1 = serde_json::json!({
            "log": { "level": "warn" },
            "inbounds": [
                {
                    "type": "socks",
                    "tag": "socks-in",
                    "listen": "127.0.0.1",
                    "listen_port": socks_port
                }
            ],
            "outbounds": [
                { "type": "direct", "tag": "direct-a" },
                { "type": "direct", "tag": "direct-b" },
                {
                    "type": "selector",
                    "tag": "select",
                    "outbounds": ["direct-a", "direct-b"],
                    "default": "direct-a"
                }
            ],
            "route": {
                "final": "select"
            },
            "experimental": {
                "clash_api": {
                    "external_controller": format!("127.0.0.1:{clash_port}")
                }
            }
        });

        let opts_v1 = Options::from_jsonc_str(&cfg_v1.to_string()).unwrap();
        let instance = Box::new(opts_v1).unwrap();
        instance.start().await.unwrap();

        let socks_addr: SocketAddr = format!("127.0.0.1:{socks_port}").parse().unwrap();
        let clash_addr = instance.clash_api().unwrap().bound_addr().unwrap();

        // Verify real TCP traffic flows through SOCKS5 -> BoxRouter -> Selector -> DirectOutbound
        let echoed = socks5_roundtrip(socks_addr, echo_addr, b"hello-pure-rust-box").await;
        assert_eq!(echoed, b"hello-pure-rust-box");

        // Switch selector to `direct-b` via Clash REST API (`PUT /proxies/select`)
        let (put_code, _) = http_json_request(
            clash_addr,
            "PUT",
            "/proxies/select",
            Some(r#"{"name":"direct-b"}"#),
        )
        .await;
        assert_eq!(put_code, 204);

        let (_, proxy_info) = http_json_request(clash_addr, "GET", "/proxies/select", None).await;
        assert_eq!(proxy_info["now"], "direct-b");

        // Hot-reload v2: replace `socks-in` on the EXACT SAME `socks_port` (tests close-before-rebind!)
        // AND add `direct-c` to `select` (tests SelectorOutbound selection preservation of `direct-b`!).
        let cfg_v2 = serde_json::json!({
            "log": { "level": "info" },
            "inbounds": [
                {
                    "type": "mixed",
                    "tag": "socks-in",
                    "listen": "127.0.0.1",
                    "listen_port": socks_port
                }
            ],
            "outbounds": [
                { "type": "direct", "tag": "direct-a" },
                { "type": "direct", "tag": "direct-b" },
                { "type": "direct", "tag": "direct-c" },
                {
                    "type": "selector",
                    "tag": "select",
                    "outbounds": ["direct-a", "direct-b", "direct-c"],
                    "default": "direct-a"
                }
            ],
            "route": {
                "final": "select"
            },
            "experimental": {
                "clash_api": {
                    "external_controller": format!("127.0.0.1:{clash_port}")
                }
            }
        });

        let opts_v2 = Options::from_jsonc_str(&cfg_v2.to_string()).unwrap();
        assert!(!instance.is_tun_changed(&opts_v2).unwrap());
        let reload_res = instance.hot_reload_with_result(&opts_v2).await.unwrap();
        assert_eq!(reload_res.outbounds.created, vec!["direct-c".to_string()]);
        assert_eq!(reload_res.outbounds.replaced, vec!["select".to_string()]);
        assert_eq!(reload_res.inbounds.replaced, vec!["socks-in".to_string()]);
        assert!(reload_res.log_level);

        // Verify `select` preserved `direct-b` across hot-reload!
        let (_, proxy_after) = http_json_request(clash_addr, "GET", "/proxies/select", None).await;
        assert_eq!(proxy_after["now"], "direct-b");

        // Verify SOCKS5 traffic STILL flows on the SAME port without restart!
        let echoed2 = socks5_roundtrip(socks_addr, echo_addr, b"after-hot-reload-same-port").await;
        assert_eq!(echoed2, b"after-hot-reload-same-port");

        instance.close().await.unwrap();
    }

    #[test]
    fn test_h_check_hot_reload_and_dependency_cycle_detection() {
        let base = Options::from_jsonc_str(
            r#"{
                "log": { "level": "info" },
                "outbounds": [
                    { "type": "direct", "tag": "d1" }
                ]
            }"#,
        )
        .unwrap();

        // Changing `ntp` is rejected by `check_hot_reload`
        let changed_ntp = Options::from_jsonc_str(
            r#"{
                "log": { "level": "info" },
                "ntp": { "enabled": true, "server": "time.apple.com" },
                "outbounds": [
                    { "type": "direct", "tag": "d1" }
                ]
            }"#,
        )
        .unwrap();
        let err = check_hot_reload(&base, &changed_ntp).unwrap_err();
        assert!(err.contains("ntp"), "unexpected error: {err}");

        // Changing `experimental.monitoring.keep_top` IS allowed by `check_hot_reload`!
        let changed_keep_top = Options::from_jsonc_str(
            r#"{
                "log": { "level": "debug" },
                "experimental": {
                    "monitoring": {
                        "keep_top": { "count": 3, "countries": ["DE", "NL"] }
                    }
                },
                "outbounds": [
                    { "type": "direct", "tag": "d1" }
                ]
            }"#,
        )
        .unwrap();
        let plan = plan_hot_reload(&base, &changed_keep_top).unwrap();
        assert!(plan.result.keep_top);
        assert!(plan.result.log_level);

        // Dependency cycle `a -> b -> a` is caught cleanly by `plan_hot_reload`
        let cycle = Options::from_jsonc_str(
            r#"{
                "outbounds": [
                    { "type": "selector", "tag": "a", "outbounds": ["b"] },
                    { "type": "selector", "tag": "b", "outbounds": ["a"] }
                ]
            }"#,
        )
        .unwrap();
        let cycle_err = plan_hot_reload(&base, &cycle).unwrap_err();
        assert!(cycle_err.contains("dependency cycle"), "got: {cycle_err}");
    }

    #[test]
    fn test_h_hinvalid_partial_vs_all_invalid_startup() {
        // 1. All proxy outbounds invalid -> `Box::new` fails cleanly
        let all_invalid = Options::from_jsonc_str(
            r#"{
                "outbounds": [
                    { "type": "direct", "tag": "direct" },
                    { "type": "hinvalid", "tag": "bad-1", "original_type": "vless", "err": "bad uuid" }
                ]
            }"#,
        )
        .unwrap();
        let err = Box::new(all_invalid).err().expect("expected all-hinvalid failure");
        assert!(err.contains("all 1 proxy outbounds/endpoints are invalid"), "got: {err}");

        // 2. Partial invalid + at least one valid proxy outbound -> `Box::new` succeeds gracefully!
        let partial = Options::from_jsonc_str(
            r#"{
                "outbounds": [
                    { "type": "direct", "tag": "direct" },
                    { "type": "hinvalid", "tag": "bad-1", "original_type": "vless", "err": "bad uuid" },
                    { "type": "socks", "tag": "good-socks", "server": "127.0.0.1", "server_port": 1080 }
                ]
            }"#,
        )
        .unwrap();
        let b = Box::new(partial).expect("partial hinvalid config must load");
        let bad_ob = b.outbound_manager().outbound("bad-1").unwrap();
        assert_eq!(bad_ob.status(), sing_box_common::adapter::ProxyStatus::Failed);
    }

    #[tokio::test]
    async fn test_h_clash_api_v2ray_stats_and_cachefile_e2e() {
        let tmp_dir = std::env::temp_dir().join(format!("sing_box_test_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let db_path = tmp_dir.join("cache.db");

        let clash_port = free_port().await;
        let v2ray_port = free_port().await;

        let cfg = serde_json::json!({
            "outbounds": [
                { "type": "direct", "tag": "d-one" },
                { "type": "direct", "tag": "d-two" },
                {
                    "type": "selector",
                    "tag": "main-group",
                    "outbounds": ["d-one", "d-two"],
                    "default": "d-one"
                }
            ],
            "experimental": {
                "cache_file": {
                    "enabled": true,
                    "path": db_path.to_string_lossy(),
                    "cache_id": "prof1"
                },
                "clash_api": {
                    "external_controller": format!("127.0.0.1:{clash_port}"),
                    "store_selected": true,
                    "store_mode": true,
                    "default_mode": "Rule"
                },
                "v2ray_api": {
                    "listen": format!("127.0.0.1:{v2ray_port}"),
                    "stats": { "enabled": true }
                }
            }
        });

        // First boot: select `d-two` & mode `Global`, persisted to `redb`
        {
            let opts = Options::from_jsonc_str(&cfg.to_string()).unwrap();
            let b = Box::new(opts).unwrap();
            b.start().await.unwrap();
            let caddr = b.clash_api().unwrap().bound_addr().unwrap();
            let (code1, _) = http_json_request(
                caddr,
                "PUT",
                "/proxies/main-group",
                Some(r#"{"name":"d-two"}"#),
            )
            .await;
            assert_eq!(code1, 204);
            let (code2, _) =
                http_json_request(caddr, "PATCH", "/configs", Some(r#"{"mode":"Global"}"#)).await;
            assert_eq!(code2, 204);

            // Query V2Ray gRPC HTTP/2 `GetSysStats`
            let vaddr = b.v2ray_api().unwrap().bound_addr().unwrap();
            let tcp = TcpStream::connect(vaddr).await.unwrap();
            let (mut h2_sender, h2_conn) = hyper::client::conn::http2::handshake(
                hyper_util::rt::TokioExecutor::new(),
                TokioIo::new(tcp),
            )
            .await
            .unwrap();
            tokio::spawn(async move {
                let _ = h2_conn.await;
            });
            let grpc_req = Request::builder()
                .method("POST")
                .uri("http://127.0.0.1/v2ray.core.app.stats.command.StatsService/GetSysStats")
                .header("content-type", "application/grpc")
                .body(Full::new(Bytes::from_static(&[0, 0, 0, 0, 0])))
                .unwrap();
            let grpc_resp = h2_sender.send_request(grpc_req).await.unwrap();
            assert_eq!(grpc_resp.status(), 200);
            let body = grpc_resp.into_body().collect().await.unwrap().to_bytes();
            assert!(body.len() >= 5);
            b.close().await.unwrap();
        }

        // Second boot: verify `CacheFile` restores `d-two` and `Global` automatically!
        {
            let opts = Options::from_jsonc_str(&cfg.to_string()).unwrap();
            let b = Box::new(opts).unwrap();
            assert_eq!(b.router().clash_mode(), "Global");
            let grp = b.outbound_manager().outbound("main-group").unwrap();
            assert_eq!(grp.as_group().unwrap().now_selected(), "d-two");
            b.close().await.unwrap();
        }

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn test_h_clash_api_close_resets_keepalive_and_websocket_for_immediate_rebind() {
        let clash_port = free_port().await;
        let cfg = serde_json::json!({
            "outbounds": [{ "type": "direct", "tag": "direct" }],
            "experimental": {
                "clash_api": {
                    "external_controller": format!("127.0.0.1:{clash_port}"),
                    "secret": "test-secret"
                }
            }
        });

        let opts1 = Options::from_jsonc_str(&cfg.to_string()).unwrap();
        let b1 = Box::new(opts1).unwrap();
        b1.start().await.unwrap();
        let caddr = b1.clash_api().unwrap().bound_addr().unwrap();

        // 1. Open a persistent HTTP/1.1 keep-alive connection (like ClashConnectionsClient)
        let mut keepalive = TcpStream::connect(caddr).await.unwrap();
        let req = format!(
            "GET /connections HTTP/1.1\r\nHost: {caddr}\r\nAuthorization: Bearer test-secret\r\nConnection: keep-alive\r\n\r\n"
        );
        keepalive.write_all(req.as_bytes()).await.unwrap();
        let mut buf = [0u8; 2048];
        let n = tokio::time::timeout(Duration::from_secs(2), keepalive.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let resp_str = String::from_utf8_lossy(&buf[..n]);
        assert!(
            resp_str.starts_with("HTTP/1.1 200"),
            "expected 200 OK on keep-alive /connections, got: {resp_str}"
        );

        // 2. Open an active WebSocket stream to /connections and leave it connected
        let mut ws_tcp = TcpStream::connect(caddr).await.unwrap();
        let ws_req = format!(
            "GET /connections?token=test-secret HTTP/1.1\r\n\
             Host: {caddr}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Version: 13\r\n\r\n"
        );
        ws_tcp.write_all(ws_req.as_bytes()).await.unwrap();
        let n_ws = tokio::time::timeout(Duration::from_secs(2), ws_tcp.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let ws_str = String::from_utf8_lossy(&buf[..n_ws]);
        assert!(
            ws_str.starts_with("HTTP/1.1 101"),
            "expected 101 Switching Protocols on /connections WS, got: {ws_str}"
        );

        // 3. Close Box #1 while BOTH keep-alive & WebSocket clients are still open;
        //    must finish promptly without hanging and reset server PCBs.
        let started_close = std::time::Instant::now();
        b1.close().await.unwrap();
        assert!(
            started_close.elapsed() < Duration::from_millis(450),
            "ClashApiServer::close() took too long with active keep-alive/WS: {:?}",
            started_close.elapsed()
        );

        // 4. Verify the keep-alive peer sees immediate EOF or ConnectionReset (server PCB gone)
        let mut probe = [0u8; 16];
        let peer_res = tokio::time::timeout(Duration::from_millis(300), keepalive.read(&mut probe))
            .await
            .expect("keep-alive client must observe close/reset promptly");
        match peer_res {
            Ok(0) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                ) => {}
            other => panic!("expected EOF or ConnectionReset on closed keep-alive, got {other:?}"),
        }

        // 5. Immediately rebind the exact same port in a fresh Box #2 (even before clients drop)
        let opts2 = Options::from_jsonc_str(&cfg.to_string()).unwrap();
        let b2 = Box::new(opts2).unwrap();
        b2.start().await.expect("immediate Clash API rebind must succeed without EADDRINUSE");
        let caddr2 = b2.clash_api().unwrap().bound_addr().unwrap();
        assert_eq!(caddr2.port(), clash_port);

        let mut verify = TcpStream::connect(caddr2).await.unwrap();
        let vreq = format!(
            "GET /version HTTP/1.1\r\nHost: {caddr2}\r\nAuthorization: Bearer test-secret\r\nConnection: close\r\n\r\n"
        );
        verify.write_all(vreq.as_bytes()).await.unwrap();
        let n2 = tokio::time::timeout(Duration::from_secs(2), verify.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(String::from_utf8_lossy(&buf[..n2]).starts_with("HTTP/1.1 200"));

        drop(ws_tcp);
        drop(keepalive);
        b2.close().await.unwrap();
    }

    #[tokio::test]
    async fn test_h_clash_api_blocklist_live_update_and_blocked_events() {
        let clash_port = free_port().await;
        let cfg = serde_json::json!({
            "log": { "level": "warn" },
            "outbounds": [{ "type": "direct", "tag": "direct" }],
            "route": { "final": "direct" },
            "experimental": {
                "clash_api": {
                    "external_controller": format!("127.0.0.1:{clash_port}")
                }
            }
        });
        let opts = Options::from_jsonc_str(&cfg.to_string()).unwrap();
        let instance = Box::new(opts).unwrap();
        instance.start().await.unwrap();
        let clash_addr = instance.clash_api().unwrap().bound_addr().unwrap();

        let (code, initial) = http_json_request(clash_addr, "GET", "/blocklist", None).await;
        assert_eq!(code, 200);
        assert_eq!(initial["rejectMode"], "default");
        assert_eq!(initial["entries"].as_array().unwrap().len(), 0);

        let body = serde_json::json!({
            "reject_mode": "drop",
            "entries": [
                { "id": "e1", "kind": "ip", "value": "203.0.113.5", "enabled": true, "note": "test" }
            ]
        })
        .to_string();
        let (put_code, updated) =
            http_json_request(clash_addr, "PUT", "/blocklist", Some(&body)).await;
        assert_eq!(put_code, 200);
        assert_eq!(updated["rejectMode"], "drop");
        assert_eq!(updated["entries"].as_array().unwrap().len(), 1);

        // Trigger a blocked attempt via router pre_match and verify `/connections` reports it
        let pm = instance.router().pre_match(
            &sing_box_common::adapter::InboundContext {
                network: "tcp".into(),
                destination: sing::Socksaddr::parse("203.0.113.5:443"),
                ..Default::default()
            },
            &[],
        );
        assert_eq!(pm.action, sing_box_common::adapter::PreMatchAction::Drop);

        let (conn_code, conn_json) =
            http_json_request(clash_addr, "GET", "/connections", None).await;
        assert_eq!(conn_code, 200);
        assert_eq!(conn_json["blockedTotal"], 1);
        let blocked = conn_json["blockedConnections"].as_array().unwrap();
        assert_eq!(blocked.len(), 1);
        assert_eq!(blocked[0]["rule"], "blocklist");
        assert_eq!(blocked[0]["rulePayload"], "203.0.113.5/32");

        let (del_code, _) =
            http_json_request(clash_addr, "DELETE", "/blocklist/events", None).await;
        assert_eq!(del_code, 204);
        let (_, conn_after) = http_json_request(clash_addr, "GET", "/connections", None).await;
        assert_eq!(conn_after["blockedConnections"].as_array().unwrap().len(), 0);

        instance.close().await.unwrap();
    }
}
