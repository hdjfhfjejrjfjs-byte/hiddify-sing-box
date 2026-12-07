//! Pure-Rust `daemon` (`StartedService` / `DaemonInstance`) and `CommandServer` / `CommandClient`
//! IPC layer (`daemon/started_service.go`, `daemon/h_hotreload.go`, `daemon/h_hiddify.go`,
//! `experimental/libbox/command_server.go` parity).

use std::collections::BTreeMap;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use sing::CancelToken;
use sing_box::{Box as SingBox, CacheFile, HotReloadResult};
use sing_box_common::adapter::Router;
use sing_box_common::log::{LogEntry, LogLevel};
use sing_box_common::monitoring::{MonitoringHub, URLTestHistory};
use sing_box_option::Options;
use sing_box_option::constant::TYPE_OOM_KILLER;
use sing_box_option::protocol::{InboundSpecific, Service as ServiceOption};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex as AsyncMutex;

use crate::platform::{OverrideOptions, PlatformHooksBridge, PlatformInterface, default_platform_interface};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusSnapshot {
    pub running: bool,
    pub memory_bytes: u64,
    pub active_connections: usize,
    pub connections_in: usize,
    pub connections_out: usize,
    pub traffic_available: bool,
    pub uplink_total: u64,
    pub downlink_total: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboundGroupItem {
    pub tag: String,
    pub item_type: String,
    pub url_test_time_ms: u64,
    pub url_test_delay_ms: u16,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboundGroupSnapshot {
    pub tag: String,
    pub group_type: String,
    pub selectable: bool,
    pub selected: String,
    pub items: Vec<OutboundGroupItem>,
}

/// Active running `sing-box` wrapper (`daemon.Instance` + `daemon/h_hiddify.go` accessors).
pub struct DaemonInstance {
    box_instance: Arc<SingBox>,
    override_options: OverrideOptions,
}

impl DaemonInstance {
    pub fn box_instance(&self) -> &Arc<SingBox> {
        &self.box_instance
    }

    pub fn monitoring(&self) -> &Arc<MonitoringHub> {
        self.box_instance.monitoring()
    }

    pub fn url_test_histories(&self) -> BTreeMap<String, URLTestHistory> {
        self.box_instance.monitoring().all_histories()
    }

    pub fn cache_file(&self) -> Option<&Arc<CacheFile>> {
        self.box_instance.cache_file()
    }

    pub fn override_options(&self) -> &OverrideOptions {
        &self.override_options
    }
}

/// Managed lifecycle service (`daemon.StartedService` + `daemon/h_hotreload.go` parity).
pub struct StartedService {
    lifecycle_lock: AsyncMutex<()>,
    instance: RwLock<Option<Arc<DaemonInstance>>>,
    platform: Arc<dyn PlatformInterface>,
    hooks_bridge: Arc<PlatformHooksBridge>,
    has_custom_platform: bool,
    oom_killer_enabled: bool,
    oom_memory_limit: u64,
    paused: AtomicBool,
    start_interrupted: AtomicBool,
    cancel_starting: Mutex<Option<CancelToken>>,
    last_error: Mutex<Option<String>>,
}

impl StartedService {
    pub fn new(
        platform: Option<Arc<dyn PlatformInterface>>,
        oom_killer_enabled: bool,
        oom_memory_limit: u64,
    ) -> Arc<Self> {
        let has_custom_platform = platform.is_some();
        let plat = platform.unwrap_or_else(default_platform_interface);
        let hooks_bridge = PlatformHooksBridge::new(Arc::clone(&plat));
        Arc::new(Self {
            lifecycle_lock: AsyncMutex::new(()),
            instance: RwLock::new(None),
            platform: plat,
            hooks_bridge,
            has_custom_platform,
            oom_killer_enabled,
            oom_memory_limit,
            paused: AtomicBool::new(false),
            start_interrupted: AtomicBool::new(false),
            cancel_starting: Mutex::new(None),
            last_error: Mutex::new(None),
        })
    }

    /// Interrupts a `start_or_reload_service` call even while its `SingBox` is still being built
    /// (`daemon/started_service.go:InterruptStart` `5e744a8cc` parity).
    pub fn interrupt_start(&self) {
        self.start_interrupted.store(true, Ordering::Release);
        if let Some(cancel) = self.cancel_starting.lock().as_ref() {
            cancel.cancel();
        }
    }

    pub fn instance(&self) -> Option<Arc<DaemonInstance>> {
        self.instance.read().clone()
    }

    pub fn platform(&self) -> &Arc<dyn PlatformInterface> {
        &self.platform
    }

    pub fn last_error(&self) -> Option<String> {
        self.last_error.lock().clone()
    }

    pub fn set_error(&self, message: impl Into<String>) {
        *self.last_error.lock() = Some(message.into());
    }

    fn apply_service_options(&self, options: &mut Options, overrides: &OverrideOptions) {
        for ib in &mut options.inbounds {
            if let InboundSpecific::Tun(ref mut tun_opts) = ib.specific {
                if overrides.auto_redirect {
                    tun_opts.auto_redirect = true;
                }
                if !overrides.include_package.is_empty() {
                    tun_opts.include_package = overrides.include_package.clone().into();
                }
                if !overrides.exclude_package.is_empty() {
                    tun_opts.exclude_package = overrides.exclude_package.clone().into();
                }
            }
        }

        if self.oom_killer_enabled
            && self.oom_memory_limit > 0
            && !options
                .services
                .iter()
                .any(|s| s.service_type == TYPE_OOM_KILLER)
        {
            let mut map = serde_json::Map::new();
            map.insert(
                "memory_limit".to_string(),
                serde_json::Value::Number(self.oom_memory_limit.into()),
            );
            options.services.push(ServiceOption {
                service_type: TYPE_OOM_KILLER.to_string(),
                tag: "libbox-oom-killer".to_string(),
                options: map,
            });
        }
    }

    /// Starts a new `Box` instance or hot-reloads the running one (`StartOrReloadService` parity).
    /// Automatically uses live `HotReload` when TUN & global options haven't changed, and falls
    /// back to clean close + restart when TUN or non-hot-reloadable options changed!
    pub async fn start_or_reload_service(
        &self,
        config_content: &str,
        overrides: Option<OverrideOptions>,
    ) -> Result<(), String> {
        let _guard = self.lifecycle_lock.lock().await;
        let ov = overrides.unwrap_or_default();
        let mut options =
            Options::from_jsonc_str(config_content).map_err(|e| format!("parse config: {e}"))?;
        self.apply_service_options(&mut options, &ov);

        let current_opt = self.instance.read().clone();
        if let Some(current) = current_opt {
            let tun_changed = current.box_instance.is_tun_changed(&options).unwrap_or(true);
            if !tun_changed && current.box_instance.check_hot_reload(&options).is_ok() {
                current.box_instance.hot_reload(&options).await?;
                *self.last_error.lock() = None;
                return Ok(());
            }
            let _ = { self.instance.write().take() };
            let _ = current.box_instance.close().await;
        }

        let start_cancel = CancelToken::new();
        self.start_interrupted.store(false, Ordering::Release);
        *self.cancel_starting.lock() = Some(start_cancel.clone());

        let hooks_opt = if self.has_custom_platform {
            let _ = self.hooks_bridge.start_monitor();
            Some(Arc::clone(&self.hooks_bridge)
                as Arc<dyn sing_box_common::adapter::PlatformHooks>)
        } else {
            None
        };
        let new_box = match SingBox::new_with_platform(options, hooks_opt) {
            Ok(b) => Arc::new(b),
            Err(err) => {
                *self.cancel_starting.lock() = None;
                if self.has_custom_platform {
                    self.hooks_bridge.stop_monitor();
                }
                return Err(err);
            }
        };
        if self.start_interrupted.load(Ordering::Acquire) || start_cancel.is_cancelled() {
            *self.cancel_starting.lock() = None;
            self.start_interrupted.store(false, Ordering::Release);
            let _ = new_box.close().await;
            if self.has_custom_platform {
                self.hooks_bridge.stop_monitor();
            }
            return Ok(());
        }
        let start_res = tokio::select! {
            biased;
            _ = start_cancel.cancelled() => {
                Err("start interrupted".to_string())
            }
            res = new_box.start() => res,
        };
        *self.cancel_starting.lock() = None;
        if self.start_interrupted.swap(false, Ordering::AcqRel) {
            let _ = new_box.close().await;
            if self.has_custom_platform {
                self.hooks_bridge.stop_monitor();
            }
            return Ok(());
        }
        if let Err(err) = start_res {
            let _ = new_box.close().await;
            if self.has_custom_platform {
                self.hooks_bridge.stop_monitor();
            }
            return Err(err);
        }
        *self.instance.write() = Some(Arc::new(DaemonInstance {
            box_instance: new_box,
            override_options: ov,
        }));
        *self.last_error.lock() = None;
        Ok(())
    }

    /// Applies `options` live with the same `OverrideOptions` + `OOMKiller` additions as at start
    /// (`daemon/h_hotreload.go` `HotReload` parity).
    pub async fn hot_reload(&self, raw_options: &Options) -> Result<HotReloadResult, String> {
        let _guard = self.lifecycle_lock.lock().await;
        let inst = self
            .instance()
            .ok_or_else(|| "service is not running".to_string())?;
        let mut new_options = raw_options.clone();
        self.apply_service_options(&mut new_options, &inst.override_options);
        inst.box_instance.hot_reload_with_result(&new_options).await
    }

    /// Reports whether `raw_options` would alter any TUN inbound (`daemon/h_hotreload.go` `IsTunChanged` parity).
    pub async fn is_tun_changed(&self, raw_options: &Options) -> Result<bool, String> {
        let _guard = self.lifecycle_lock.lock().await;
        let inst = self
            .instance()
            .ok_or_else(|| "service is not running".to_string())?;
        let mut new_options = raw_options.clone();
        self.apply_service_options(&mut new_options, &inst.override_options);
        inst.box_instance.is_tun_changed(&new_options)
    }

    pub async fn close_service(&self) -> Result<(), String> {
        let _guard = self.lifecycle_lock.lock().await;
        let taken = self.instance.write().take();
        if self.has_custom_platform {
            self.hooks_bridge.stop_monitor();
        }
        if let Some(inst) = taken {
            inst.box_instance.close().await?;
        }
        Ok(())
    }

    pub fn read_status(&self) -> StatusSnapshot {
        let Some(inst) = self.instance() else {
            return StatusSnapshot::default();
        };
        let cm = inst.box_instance.router().connection_manager();
        let active = cm.active_count();
        let real_mem = hiddify_net::sys_metrics::process_memory_bytes();
        let memory_bytes = if real_mem > 0 {
            real_mem
        } else {
            (active as u64) * 32768 + (8 * 1024 * 1024)
        };
        StatusSnapshot {
            running: true,
            memory_bytes,
            active_connections: active,
            connections_in: active,
            connections_out: active,
            traffic_available: true,
            uplink_total: cm.total_upload(),
            downlink_total: cm.total_download(),
        }
    }

    pub fn groups(&self) -> Vec<OutboundGroupSnapshot> {
        let Some(inst) = self.instance() else {
            return Vec::new();
        };
        let om = inst.box_instance.outbound_manager();
        let mon = inst.box_instance.monitoring();
        let mut out = Vec::new();
        for ob in om.outbounds() {
            let Some(grp) = ob.as_group() else {
                continue;
            };
            let members = grp.all_members();
            let mut items = Vec::with_capacity(members.len());
            for m in members {
                let m_type = om
                    .outbound(&m)
                    .map(|x| x.outbound_type().to_string())
                    .unwrap_or_default();
                let h = mon.history(&m).unwrap_or_default();
                items.push(OutboundGroupItem {
                    tag: m,
                    item_type: m_type,
                    url_test_time_ms: h.timestamp_unix_ms,
                    url_test_delay_ms: h.delay_ms,
                });
            }
            out.push(OutboundGroupSnapshot {
                tag: ob.tag().to_string(),
                group_type: ob.outbound_type().to_string(),
                selectable: ob.outbound_type() == sing_box_option::constant::TYPE_SELECTOR,
                selected: grp.now_selected(),
                items,
            });
        }
        out
    }

    pub fn select_outbound(&self, group_tag: &str, outbound_tag: &str) -> Result<(), String> {
        let inst = self
            .instance()
            .ok_or_else(|| "service is not running".to_string())?;
        let ob = inst
            .box_instance
            .outbound_manager()
            .outbound(group_tag)
            .ok_or_else(|| format!("group not found: {group_tag}"))?;
        let grp = ob
            .as_group()
            .ok_or_else(|| format!("outbound [{group_tag}] is not a group"))?;
        if !grp.select_outbound(outbound_tag) {
            return Err(format!(
                "group [{group_tag}] rejected selection [{outbound_tag}]"
            ));
        }
        if let Some(cf) = inst.box_instance.cache_file() {
            let _ = cf.store_selected(group_tag, outbound_tag);
        }
        Ok(())
    }

    pub async fn url_test(&self, outbound_tag: &str, url: Option<&str>) -> Result<u16, String> {
        let inst = self
            .instance()
            .ok_or_else(|| "service is not running".to_string())?;
        let ob = inst
            .box_instance
            .outbound_manager()
            .outbound(outbound_tag)
            .ok_or_else(|| format!("outbound not found: {outbound_tag}"))?;
        let cancel = CancelToken::new();
        inst.box_instance
            .monitoring()
            .url_test_on_demand(&cancel, &ob, url)
            .await
            .map_err(|e| e.to_string())
    }

    pub fn set_clash_mode(&self, mode: &str) -> Result<(), String> {
        let inst = self
            .instance()
            .ok_or_else(|| "service is not running".to_string())?;
        inst.box_instance.router().set_clash_mode(mode);
        if let Some(cf) = inst.box_instance.cache_file() {
            let _ = cf.store_mode(mode);
        }
        Ok(())
    }

    pub fn clash_mode(&self) -> String {
        self.instance()
            .map(|i| i.box_instance.router().clash_mode())
            .unwrap_or_default()
    }

    pub fn close_all_connections(&self) -> usize {
        self.instance()
            .map(|i| {
                i.box_instance
                    .router()
                    .connection_manager()
                    .close_all_connections()
            })
            .unwrap_or(0)
    }

    pub fn recent_logs(&self) -> Vec<(String, String, String)> {
        let Some(inst) = self.instance() else {
            return Vec::new();
        };
        inst.box_instance
            .log_factory()
            .recent_entries()
            .into_iter()
            .map(|LogEntry { level, tag, message, .. }| {
                (level.as_str().to_string(), tag, message)
            })
            .collect()
    }

    pub fn write_message(&self, level: LogLevel, message: impl Into<String>) {
        if let Some(inst) = self.instance() {
            inst.box_instance
                .log_factory()
                .emit(level, "libbox", message.into());
        }
    }

    pub fn pause(&self) {
        self.paused.store(true, Ordering::Release);
        if let Some(inst) = self.instance() {
            for ob in inst.box_instance.outbound_manager().outbounds() {
                ob.close_idle_connections();
            }
        }
    }

    pub fn wake(&self) {
        self.paused.store(false, Ordering::Release);
        self.reset_network();
    }

    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::Acquire)
    }

    pub fn reset_network(&self) {
        if let Some(inst) = self.instance() {
            Router::reset_network(inst.box_instance.router().as_ref());
        }
        self.platform.clear_dns_cache();
    }
}

// ============================================================================
// IPC CommandServer & CommandClient (Unix Domain Socket + Loopback TCP)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum IpcRequest {
    StartOrReload {
        config_content: String,
        overrides: Option<OverrideOptions>,
    },
    HotReload {
        config_content: String,
    },
    IsTunChanged {
        config_content: String,
    },
    CloseService,
    ReadStatus,
    ListGroups,
    SelectOutbound {
        group_tag: String,
        outbound_tag: String,
    },
    UrlTest {
        outbound_tag: String,
        url: Option<String>,
    },
    SetClashMode {
        mode: String,
    },
    GetClashMode,
    CloseAllConnections,
    RecentLogs,
    Pause,
    Wake,
    ResetNetwork,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AuthenticatedEnvelope {
    secret: String,
    request: IpcRequest,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum IpcResponse {
    Ok,
    Error(String),
    HotReload(HotReloadResult),
    TunChanged(bool),
    Status(StatusSnapshot),
    Groups(Vec<OutboundGroupSnapshot>),
    DelayMs(u16),
    ClashMode(String),
    ClosedCount(usize),
    Logs(Vec<(String, String, String)>),
}

async fn write_ipc_frame<W: AsyncWrite + Unpin>(w: &mut W, payload: &[u8]) -> io::Result<()> {
    let len = (payload.len() as u32).to_be_bytes();
    w.write_all(&len).await?;
    w.write_all(payload).await?;
    w.flush().await
}

async fn read_ipc_frame<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<Vec<u8>> {
    let mut len_b = [0u8; 4];
    r.read_exact(&mut len_b).await?;
    let len = u32::from_be_bytes(len_b) as usize;
    if len > (64 << 20) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "IPC frame exceeds 64 MiB",
        ));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).await?;
    Ok(buf)
}

async fn dispatch_ipc_request(service: &StartedService, req: IpcRequest) -> IpcResponse {
    match req {
        IpcRequest::StartOrReload {
            config_content,
            overrides,
        } => match service.start_or_reload_service(&config_content, overrides).await {
            Ok(()) => IpcResponse::Ok,
            Err(e) => IpcResponse::Error(e),
        },
        IpcRequest::HotReload { config_content } => {
            match Options::from_jsonc_str(&config_content).map_err(|e| e.to_string()) {
                Ok(opts) => match service.hot_reload(&opts).await {
                    Ok(res) => IpcResponse::HotReload(res),
                    Err(e) => IpcResponse::Error(e),
                },
                Err(e) => IpcResponse::Error(e),
            }
        }
        IpcRequest::IsTunChanged { config_content } => {
            match Options::from_jsonc_str(&config_content).map_err(|e| e.to_string()) {
                Ok(opts) => match service.is_tun_changed(&opts).await {
                    Ok(changed) => IpcResponse::TunChanged(changed),
                    Err(e) => IpcResponse::Error(e),
                },
                Err(e) => IpcResponse::Error(e),
            }
        }
        IpcRequest::CloseService => match service.close_service().await {
            Ok(()) => IpcResponse::Ok,
            Err(e) => IpcResponse::Error(e),
        },
        IpcRequest::ReadStatus => IpcResponse::Status(service.read_status()),
        IpcRequest::ListGroups => IpcResponse::Groups(service.groups()),
        IpcRequest::SelectOutbound {
            group_tag,
            outbound_tag,
        } => match service.select_outbound(&group_tag, &outbound_tag) {
            Ok(()) => IpcResponse::Ok,
            Err(e) => IpcResponse::Error(e),
        },
        IpcRequest::UrlTest { outbound_tag, url } => {
            match service.url_test(&outbound_tag, url.as_deref()).await {
                Ok(ms) => IpcResponse::DelayMs(ms),
                Err(e) => IpcResponse::Error(e),
            }
        }
        IpcRequest::SetClashMode { mode } => match service.set_clash_mode(&mode) {
            Ok(()) => IpcResponse::Ok,
            Err(e) => IpcResponse::Error(e),
        },
        IpcRequest::GetClashMode => IpcResponse::ClashMode(service.clash_mode()),
        IpcRequest::CloseAllConnections => {
            IpcResponse::ClosedCount(service.close_all_connections())
        }
        IpcRequest::RecentLogs => IpcResponse::Logs(service.recent_logs()),
        IpcRequest::Pause => {
            service.pause();
            IpcResponse::Ok
        }
        IpcRequest::Wake => {
            service.wake();
            IpcResponse::Ok
        }
        IpcRequest::ResetNetwork => {
            service.reset_network();
            IpcResponse::Ok
        }
    }
}

async fn serve_ipc_stream<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    service: Arc<StartedService>,
    expected_secret: String,
) {
    while let Ok(raw) = read_ipc_frame(&mut stream).await {
        let resp = match serde_json::from_slice::<AuthenticatedEnvelope>(&raw) {
            Ok(env) => {
                if !expected_secret.is_empty() && env.secret != expected_secret {
                    IpcResponse::Error("unauthenticated: invalid command secret".into())
                } else {
                    dispatch_ipc_request(&service, env.request).await
                }
            }
            Err(e) => IpcResponse::Error(format!("malformed IPC request: {e}")),
        };
        let Ok(encoded) = serde_json::to_vec(&resp) else {
            break;
        };
        if write_ipc_frame(&mut stream, &encoded).await.is_err() {
            break;
        }
    }
}

#[derive(Debug, Clone)]
pub enum CommandEndpoint {
    Tcp(SocketAddr),
    Unix(PathBuf),
}

pub struct CommandServer {
    service: Arc<StartedService>,
    base_path: PathBuf,
    listen_port: u16,
    secret: String,
    bound_endpoint: Mutex<Option<CommandEndpoint>>,
    cancel: Mutex<CancelToken>,
    accept_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl CommandServer {
    pub fn new(
        service: Arc<StartedService>,
        base_path: impl Into<PathBuf>,
        listen_port: u16,
        secret: impl Into<String>,
    ) -> Arc<Self> {
        Arc::new(Self {
            service,
            base_path: base_path.into(),
            listen_port,
            secret: secret.into(),
            bound_endpoint: Mutex::new(None),
            cancel: Mutex::new(CancelToken::new()),
            accept_task: Mutex::new(None),
        })
    }

    pub fn service(&self) -> &Arc<StartedService> {
        &self.service
    }

    pub fn bound_endpoint(&self) -> Option<CommandEndpoint> {
        self.bound_endpoint.lock().clone()
    }

    pub async fn start(&self) -> io::Result<CommandEndpoint> {
        let tok = CancelToken::new();
        *self.cancel.lock() = tok.clone();

        #[cfg(unix)]
        if self.listen_port == 0 {
            std::fs::create_dir_all(&self.base_path)?;
            let sock_path = self.base_path.join("command.sock");
            let _ = std::fs::remove_file(&sock_path);
            let listener = tokio::net::UnixListener::bind(&sock_path)?;
            let ep = CommandEndpoint::Unix(sock_path);
            *self.bound_endpoint.lock() = Some(ep.clone());
            let svc = Arc::clone(&self.service);
            let sec = self.secret.clone();
            let handle = tokio::spawn(async move {
                loop {
                    let acc = tokio::select! {
                        _ = tok.cancelled() => break,
                        r = listener.accept() => r,
                    };
                    let Ok((stream, _)) = acc else { break };
                    let s = Arc::clone(&svc);
                    let sc = sec.clone();
                    tokio::spawn(async move {
                        serve_ipc_stream(stream, s, sc).await;
                    });
                }
            });
            *self.accept_task.lock() = Some(handle);
            return Ok(ep);
        }

        let bind_port = self.listen_port;
        let listener = TcpListener::bind(("127.0.0.1", bind_port)).await?;
        let local_addr = listener.local_addr()?;
        let ep = CommandEndpoint::Tcp(local_addr);
        *self.bound_endpoint.lock() = Some(ep.clone());
        let svc = Arc::clone(&self.service);
        let sec = self.secret.clone();
        let handle = tokio::spawn(async move {
            loop {
                let acc = tokio::select! {
                    _ = tok.cancelled() => break,
                    r = listener.accept() => r,
                };
                let Ok((stream, _)) = acc else { break };
                let s = Arc::clone(&svc);
                let sc = sec.clone();
                tokio::spawn(async move {
                    serve_ipc_stream(stream, s, sc).await;
                });
            }
        });
        *self.accept_task.lock() = Some(handle);
        Ok(ep)
    }

    pub async fn close(&self) {
        self.cancel.lock().cancel();
        let task = self.accept_task.lock().take();
        if let Some(h) = task {
            let _ = h.await;
        }
        let _ = self.service.close_service().await;
        if let Some(CommandEndpoint::Unix(p)) = self.bound_endpoint.lock().take() {
            let _ = std::fs::remove_file(p);
        }
    }
}

#[derive(Clone)]
pub struct CommandClient {
    endpoint: CommandEndpoint,
    secret: String,
}

impl CommandClient {
    pub fn new(endpoint: CommandEndpoint, secret: impl Into<String>) -> Self {
        Self {
            endpoint,
            secret: secret.into(),
        }
    }

    pub fn from_unix_socket(base_path: &Path, secret: impl Into<String>) -> Self {
        Self::new(
            CommandEndpoint::Unix(base_path.join("command.sock")),
            secret,
        )
    }

    pub fn from_tcp(addr: SocketAddr, secret: impl Into<String>) -> Self {
        Self::new(CommandEndpoint::Tcp(addr), secret)
    }

    pub async fn call(&self, request: IpcRequest) -> Result<IpcResponse, String> {
        let env = AuthenticatedEnvelope {
            secret: self.secret.clone(),
            request,
        };
        let encoded = serde_json::to_vec(&env).map_err(|e| e.to_string())?;
        let raw_resp = match &self.endpoint {
            CommandEndpoint::Tcp(addr) => {
                let mut s = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
                write_ipc_frame(&mut s, &encoded)
                    .await
                    .map_err(|e| e.to_string())?;
                read_ipc_frame(&mut s).await.map_err(|e| e.to_string())?
            }
            #[cfg(unix)]
            CommandEndpoint::Unix(path) => {
                let mut s = tokio::net::UnixStream::connect(path)
                    .await
                    .map_err(|e| e.to_string())?;
                write_ipc_frame(&mut s, &encoded)
                    .await
                    .map_err(|e| e.to_string())?;
                read_ipc_frame(&mut s).await.map_err(|e| e.to_string())?
            }
            #[cfg(not(unix))]
            CommandEndpoint::Unix(_) => {
                return Err("Unix domain sockets are not supported on this platform".into());
            }
        };
        serde_json::from_slice::<IpcResponse>(&raw_resp).map_err(|e| e.to_string())
    }

    pub async fn start_or_reload(
        &self,
        config_content: impl Into<String>,
        overrides: Option<OverrideOptions>,
    ) -> Result<(), String> {
        match self
            .call(IpcRequest::StartOrReload {
                config_content: config_content.into(),
                overrides,
            })
            .await?
        {
            IpcResponse::Ok => Ok(()),
            IpcResponse::Error(e) => Err(e),
            other => Err(format!("unexpected response: {other:?}")),
        }
    }

    pub async fn hot_reload(&self, config_content: impl Into<String>) -> Result<HotReloadResult, String> {
        match self
            .call(IpcRequest::HotReload {
                config_content: config_content.into(),
            })
            .await?
        {
            IpcResponse::HotReload(r) => Ok(r),
            IpcResponse::Error(e) => Err(e),
            other => Err(format!("unexpected response: {other:?}")),
        }
    }

    pub async fn is_tun_changed(&self, config_content: impl Into<String>) -> Result<bool, String> {
        match self
            .call(IpcRequest::IsTunChanged {
                config_content: config_content.into(),
            })
            .await?
        {
            IpcResponse::TunChanged(b) => Ok(b),
            IpcResponse::Error(e) => Err(e),
            other => Err(format!("unexpected response: {other:?}")),
        }
    }

    pub async fn read_status(&self) -> Result<StatusSnapshot, String> {
        match self.call(IpcRequest::ReadStatus).await? {
            IpcResponse::Status(s) => Ok(s),
            IpcResponse::Error(e) => Err(e),
            other => Err(format!("unexpected response: {other:?}")),
        }
    }

    pub async fn list_groups(&self) -> Result<Vec<OutboundGroupSnapshot>, String> {
        match self.call(IpcRequest::ListGroups).await? {
            IpcResponse::Groups(g) => Ok(g),
            IpcResponse::Error(e) => Err(e),
            other => Err(format!("unexpected response: {other:?}")),
        }
    }

    pub async fn select_outbound(&self, group_tag: &str, outbound_tag: &str) -> Result<(), String> {
        match self
            .call(IpcRequest::SelectOutbound {
                group_tag: group_tag.to_string(),
                outbound_tag: outbound_tag.to_string(),
            })
            .await?
        {
            IpcResponse::Ok => Ok(()),
            IpcResponse::Error(e) => Err(e),
            other => Err(format!("unexpected response: {other:?}")),
        }
    }

    pub async fn close_service(&self) -> Result<(), String> {
        match self.call(IpcRequest::CloseService).await? {
            IpcResponse::Ok => Ok(()),
            IpcResponse::Error(e) => Err(e),
            other => Err(format!("unexpected response: {other:?}")),
        }
    }
}
