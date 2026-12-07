use std::collections::HashMap;
use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use ipnet::IpNet;
use parking_lot::{Mutex, RwLock};
use sing::{ArcPacketConn, BoxStream, CancelToken, Dialer, SocksHost, Socksaddr};
use sing_box_option::badoption::{
    DomainResolveOptions, DomainStrategy, InterfaceType, NetworkStrategy,
};

/// Four-stage component startup lifecycle (`adapter.StartStage` parity).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StartStage {
    Initialize = 0,
    Start = 1,
    PostStart = 2,
    Started = 3,
}

impl StartStage {
    pub const ALL: [Self; 4] = [
        Self::Initialize,
        Self::Start,
        Self::PostStart,
        Self::Started,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Initialize => "initialize",
            Self::Start => "start",
            Self::PostStart => "post-start",
            Self::Started => "finish-start",
        }
    }
}

impl fmt::Display for StartStage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[async_trait]
pub trait Lifecycle: Send + Sync + 'static {
    async fn start_stage(&self, stage: StartStage, cancel: &CancelToken) -> io::Result<()> {
        let _ = (stage, cancel);
        Ok(())
    }

    async fn close(&self) -> io::Result<()> {
        Ok(())
    }
}

/// Connection readiness state of an outbound or endpoint (`adapter/h_status.go`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ProxyStatus {
    #[default]
    Ready = 0,
    Connecting = 1,
    Reconnecting = 2,
    Searching = 3,
    Failed = 4,
    Registering = 5,
}

impl ProxyStatus {
    pub const fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Ready,
            1 => Self::Connecting,
            2 => Self::Reconnecting,
            3 => Self::Searching,
            4 => Self::Failed,
            5 => Self::Registering,
            _ => Self::Failed,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::Connecting => "connecting",
            Self::Reconnecting => "reconnecting",
            Self::Searching => "searching",
            Self::Failed => "failed",
            Self::Registering => "registering",
        }
    }

    pub const fn is_ready(self) -> bool {
        matches!(self, Self::Ready)
    }

    pub const fn is_warming(self) -> bool {
        matches!(self, Self::Searching | Self::Registering)
    }
}

impl fmt::Display for ProxyStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Tracks whether a tunnel has ever reached `Ready`, distinguishing `Connecting` vs `Reconnecting`.
#[derive(Debug, Default)]
pub struct StatusTracker {
    was_ready: AtomicBool,
    override_status: AtomicU8,
    has_override: AtomicBool,
}

impl StatusTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn status(&self, ready: bool) -> ProxyStatus {
        if self.has_override.load(Ordering::Acquire) {
            return ProxyStatus::from_u8(self.override_status.load(Ordering::Acquire));
        }
        if ready {
            self.was_ready.store(true, Ordering::Release);
            ProxyStatus::Ready
        } else if self.was_ready.load(Ordering::Acquire) {
            ProxyStatus::Reconnecting
        } else {
            ProxyStatus::Connecting
        }
    }

    pub fn set_override(&self, status: Option<ProxyStatus>) {
        match status {
            Some(s) => {
                self.override_status.store(s as u8, Ordering::Release);
                self.has_override.store(true, Ordering::Release);
            }
            None => {
                self.has_override.store(false, Ordering::Release);
            }
        }
    }
}

/// Thread-safe holder for the last failure message of a retrying outbound/endpoint (`adapter.LastError`).
#[derive(Debug, Default)]
pub struct LastError {
    err: RwLock<Option<String>>,
}

impl LastError {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set(&self, msg: Option<String>) {
        *self.err.write() = msg;
    }

    pub fn get(&self) -> Option<String> {
        self.err.read().clone()
    }
}

/// Process ownership metadata (`adapter.ConnectionOwner`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProcessInfo {
    pub process_id: u32,
    pub user_id: i32,
    pub user_name: String,
    pub process_name: String,
    pub process_path: String,
    pub package_names: Vec<String>,
}

/// Per-connection routing & sniffing context (`adapter.InboundContext`).
#[derive(Debug, Clone, Default)]
pub struct InboundContext {
    pub inbound: String,
    pub inbound_type: String,
    pub ip_version: u8,
    pub network: String,
    pub source: Socksaddr,
    pub destination: Socksaddr,
    pub origin_destination: Socksaddr,
    pub route_original_destination: Socksaddr,
    pub tunnel_source: String,
    pub tunnel_destination: String,
    pub user: String,
    pub outbound: String,
    pub real_outbound: String,
    pub ipv6_route_lookahead: bool,
    pub route_rule: String,
    pub route_outbound: String,

    // Sniffer fields
    pub protocol: String,
    pub domain: String,
    pub client: String,
    pub sniffer_names: Vec<String>,

    // Route options actions
    pub udp_disable_domain_unmapping: bool,
    pub udp_connect: bool,
    pub udp_timeout: Option<Duration>,
    pub tls_fragment: bool,
    pub tls_fragment_fallback_delay: Duration,
    pub tls_record_fragment: bool,
    pub tls_spoof: String,
    pub tls_spoof_method: String,

    pub network_strategy: Option<NetworkStrategy>,
    pub network_type: Vec<InterfaceType>,
    pub fallback_network_type: Vec<InterfaceType>,
    pub fallback_delay: Duration,

    pub destination_addresses: Vec<IpAddr>,
    pub source_geoip_code: String,
    pub geoip_code: String,
    pub process_info: Option<ProcessInfo>,
    pub source_mac_address: String,
    pub source_hostname: String,
    pub query_type: u16,
    pub query_client_subnet: Option<IpNet>,
    pub query_dnssec: bool,
    pub fake_ip: bool,
    pub pre_match: bool,
    pub ip_cidr_match_source: bool,
}

impl InboundContext {
    pub fn effective_domain(&self) -> &str {
        if !self.domain.is_empty() {
            &self.domain
        } else if let SocksHost::Fqdn(ref d) = self.destination.host {
            d.as_str()
        } else {
            ""
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreMatchAction {
    Continue,
    Flow,
    Reject,
    Drop,
    Bypass,
    HijackDns,
}

pub struct PreMatchResult {
    pub action: PreMatchAction,
    pub outbound: Option<Arc<dyn Outbound>>,
    pub destination: Option<SocketAddr>,
    pub udp_timeout: Option<Duration>,
}

/// Core Inbound contract (`adapter.Inbound`).
#[async_trait]
pub trait Inbound: Lifecycle {
    fn inbound_type(&self) -> &str;
    fn tag(&self) -> &str;
}

/// Core Outbound contract (`adapter.Outbound`), extending `sing::Dialer`.
#[async_trait]
pub trait Outbound: Dialer + Lifecycle {
    fn outbound_type(&self) -> &str;
    fn tag(&self) -> &str;

    fn networks(&self) -> &[String];

    fn dependencies(&self) -> &[String] {
        &[]
    }

    fn status(&self) -> ProxyStatus {
        ProxyStatus::Ready
    }

    fn status_error(&self) -> Option<String> {
        None
    }

    /// Used when routing with explicit per-connection `InboundContext`.
    async fn dial_with_context(
        &self,
        cancel: &CancelToken,
        ctx: &InboundContext,
    ) -> io::Result<BoxStream> {
        self.dial_stream(cancel, &ctx.destination).await
    }

    async fn listen_packet_with_context(
        &self,
        cancel: &CancelToken,
        ctx: &InboundContext,
    ) -> io::Result<ArcPacketConn> {
        self.listen_packet(cancel, &ctx.destination).await
    }

    /// Preferred-route domain check (`preferred_by` rule support for WireGuard/Tailscale/OpenVPN/OpenConnect).
    fn preferred_domain(&self, _domain: &str) -> bool {
        false
    }

    /// Preferred-route IP check (`preferred_by` rule support).
    fn preferred_address(&self, _addr: IpAddr) -> bool {
        false
    }

    /// Downcast to `OutboundGroup` if this outbound is a group (`selector`, `urltest`, `balancer`, `fallback`).
    fn as_group(&self) -> Option<&dyn OutboundGroup> {
        None
    }

    /// Reports whether every connection dialed through this outbound is forwarded by the server
    /// to a single fixed target regardless of destination (`adapter/h_fixed_target.go` `0950b6d05` parity).
    fn fixed_target(&self) -> bool {
        false
    }

    fn close_idle_connections(&self) {}
}

/// Group outbound operations (`adapter.OutboundGroup` + Clash API / `libbox` group selection).
pub trait OutboundGroup: Outbound {
    fn now_selected(&self) -> String;
    fn all_members(&self) -> Vec<String>;
    fn select_outbound(&self, _tag: &str) -> bool {
        false
    }
    fn set_interrupt_external(&self, _interrupt: bool) {}
    /// Returns `true` when this group spreads connections across members (`round-robin`, `random`,
    /// `consistent-hashing`, `sticky-sessions`) rather than pinning a single active target (`connectedVia == ""` parity).
    fn is_spreading_balancer(&self) -> bool {
        false
    }
    /// Returns the balancer strategy wire name (`"lowest-delay"`, `"round-robin"`, ...) when this group is a balancer.
    fn balancer_strategy_name(&self) -> Option<&str> {
        None
    }
}

/// Endpoint contract (`adapter.Endpoint` — acts as both an `Inbound` packet source and an `Outbound`).
#[async_trait]
pub trait Endpoint: Outbound {
    fn on_demand(&self) -> bool {
        false
    }

    fn set_keep_idle_connections(&self, _keep: bool) {}
}

/// Background service contract (`adapter.BoxService`).
#[async_trait]
pub trait BoxService: Lifecycle {
    fn service_type(&self) -> &str;
    fn tag(&self) -> &str;
}

#[derive(Debug, Clone, Default)]
pub struct DnsQueryOptions {
    pub strategy: DomainStrategy,
    pub timeout: Option<Duration>,
    pub disable_cache: bool,
    pub disable_optimistic_cache: bool,
    pub rewrite_ttl: Option<u32>,
    pub client_subnet: Option<IpNet>,
}

/// Raw DNS wire transport (`adapter.DNSTransport`).
#[async_trait]
pub trait DnsTransport: Lifecycle {
    fn transport_type(&self) -> &str;
    fn tag(&self) -> &str;
    fn dependencies(&self) -> &[String] {
        &[]
    }

    /// Exchanges a raw RFC 1035 DNS wire query and returns the raw wire response.
    async fn exchange(&self, cancel: &CancelToken, wire_query: &[u8]) -> io::Result<Vec<u8>>;
}

pub trait DnsTransportManager: Send + Sync + 'static {
    fn transport(&self, tag: &str) -> Option<Arc<dyn DnsTransport>>;
    fn default_transport(&self) -> Option<Arc<dyn DnsTransport>>;
    fn direct_fallback_transport(&self) -> Option<Arc<dyn DnsTransport>> {
        self.default_transport()
    }
    fn transports(&self) -> Vec<Arc<dyn DnsTransport>>;
}

/// Persistent WARP / MASQUE registered-device cache (`adapter.CacheFile` WARP subset).
pub trait WarpProfileStore: Send + Sync + 'static {
    fn load_warp_profile(&self, unique_id: &str) -> Option<Vec<u8>>;
    fn save_warp_profile(&self, unique_id: &str, payload: &[u8]) -> io::Result<()>;
    fn load_masque_profile(&self, unique_id: &str) -> Option<Vec<u8>>;
    fn save_masque_profile(&self, unique_id: &str, payload: &[u8]) -> io::Result<()>;
}

/// Default upstream interface snapshot reported by a host `NWPathMonitor` / `ConnectivityManager`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DefaultInterfaceInfo {
    pub name: String,
    pub index: Option<u32>,
    pub is_expensive: bool,
    pub is_constrained: bool,
}

/// Safe runtime hooks into a mobile/extension host (`libbox::PlatformInterface` bridge).
pub trait PlatformHooks: Send + Sync + 'static {
    fn open_tun(
        &self,
        _options: &sing_box_option::protocol::TunInboundOptions,
    ) -> io::Result<i32> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "host OpenTun not configured",
        ))
    }

    fn use_protect_socket(&self) -> bool {
        false
    }

    fn protect_socket(&self, _fd: i32) -> io::Result<()> {
        Ok(())
    }

    fn under_network_extension(&self) -> bool {
        false
    }

    fn default_interface(&self) -> Option<DefaultInterfaceInfo> {
        None
    }

    fn find_process_info(
        &self,
        _network: &str,
        _source: SocketAddr,
        _destination: SocketAddr,
    ) -> Option<ProcessInfo> {
        None
    }

    fn read_wifi_state(&self) -> Option<(String, String)> {
        None
    }

    fn clear_dns_cache(&self) {}
}

pub trait OutboundManager: Send + Sync + 'static {
    fn outbound(&self, tag: &str) -> Option<Arc<dyn Outbound>>;
    fn default_outbound(&self) -> Option<Arc<dyn Outbound>>;
    fn outbounds(&self) -> Vec<Arc<dyn Outbound>>;
    fn platform_hooks(&self) -> Option<Arc<dyn PlatformHooks>> {
        None
    }
    fn default_domain_resolver(&self) -> Option<DomainResolveOptions> {
        None
    }
    fn default_interface_bind(&self) -> Option<DefaultInterfaceInfo> {
        None
    }
    fn default_routing_mark(&self) -> u32 {
        0
    }
}

pub trait EndpointManager: Send + Sync + 'static {
    fn endpoint(&self, tag: &str) -> Option<Arc<dyn Endpoint>>;
    fn endpoints(&self) -> Vec<Arc<dyn Endpoint>>;
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RuleSetMetadata {
    pub contains_process_rule: bool,
    pub contains_wifi_rule: bool,
    pub contains_ip_cidr_rule: bool,
    pub contains_dns_query_type_rule: bool,
    pub contains_non_ip_cidr_rule: bool,
}

#[async_trait]
pub trait RuleSet: Send + Sync + 'static {
    fn name(&self) -> &str;
    fn metadata(&self) -> RuleSetMetadata;
    fn matches(&self, ctx: &InboundContext) -> bool;
    fn extract_ip_prefixes(&self) -> Vec<IpNet> {
        Vec::new()
    }
    async fn update(&self, _cancel: &CancelToken) -> io::Result<()> {
        Ok(())
    }
}

/// Connection observer hook (`adapter.ConnectionTracker` for Clash API ConnectionManager & V2Ray StatsService).
pub trait ConnectionTracker: Send + Sync + 'static {
    fn routed_stream(
        &self,
        stream: BoxStream,
        ctx: &InboundContext,
        outbound: &dyn Outbound,
    ) -> BoxStream;

    fn routed_packet_conn(
        &self,
        conn: ArcPacketConn,
        ctx: &InboundContext,
        outbound: &dyn Outbound,
    ) -> ArcPacketConn;
}

/// Core Router contract (`adapter.Router`).
#[async_trait]
pub trait Router: Lifecycle {
    async fn route_stream(
        &self,
        cancel: CancelToken,
        stream: BoxStream,
        ctx: InboundContext,
    ) -> io::Result<()>;

    async fn route_packet_conn(
        &self,
        cancel: CancelToken,
        conn: ArcPacketConn,
        ctx: InboundContext,
    ) -> io::Result<()>;

    fn pre_match(&self, ctx: &InboundContext, first_packet: &[u8]) -> PreMatchResult;

    async fn hijack_dns_packet(
        &self,
        cancel: &CancelToken,
        payload: &[u8],
        ctx: &InboundContext,
    ) -> io::Result<Vec<u8>>;

    fn rule_set(&self, tag: &str) -> Option<Arc<dyn RuleSet>>;

    fn append_tracker(&self, tracker: Arc<dyn ConnectionTracker>);

    fn reset_network(&self);

    /// Reports whether an outbound is known to lack IPv6 connectivity (`route.ipv6_fallback` & `ipv6_unavailable_via`).
    fn outbound_ipv6_supported(&self, _tag: &str) -> Option<bool> {
        None
    }
}

/// Simple in-memory `OutboundManager` registry used by tests and runtime wiring.
#[derive(Default)]
pub struct SimpleOutboundRegistry {
    map: RwLock<HashMap<String, Arc<dyn Outbound>>>,
    order: RwLock<Vec<Arc<dyn Outbound>>>,
    default_tag: Mutex<Option<String>>,
}

impl SimpleOutboundRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&self, outbound: Arc<dyn Outbound>) {
        let tag = outbound.tag().to_string();
        if !tag.is_empty() {
            self.map.write().insert(tag.clone(), Arc::clone(&outbound));
            let mut def = self.default_tag.lock();
            if def.is_none() {
                *def = Some(tag);
            }
        }
        self.order.write().push(outbound);
    }

    pub fn set_default(&self, tag: impl Into<String>) {
        *self.default_tag.lock() = Some(tag.into());
    }

    pub fn replace_all(&self, items: Vec<Arc<dyn Outbound>>, default_tag: Option<String>) {
        let mut m = HashMap::with_capacity(items.len());
        for item in &items {
            if !item.tag().is_empty() {
                m.insert(item.tag().to_string(), Arc::clone(item));
            }
        }
        *self.map.write() = m;
        *self.order.write() = items;
        *self.default_tag.lock() = default_tag;
    }
}

impl OutboundManager for SimpleOutboundRegistry {
    fn outbound(&self, tag: &str) -> Option<Arc<dyn Outbound>> {
        self.map.read().get(tag).cloned()
    }

    fn default_outbound(&self) -> Option<Arc<dyn Outbound>> {
        if let Some(ref tag) = *self.default_tag.lock() {
            if let Some(out) = self.map.read().get(tag).cloned() {
                return Some(out);
            }
        }
        self.order.read().first().cloned()
    }

    fn outbounds(&self) -> Vec<Arc<dyn Outbound>> {
        self.order.read().clone()
    }
}
