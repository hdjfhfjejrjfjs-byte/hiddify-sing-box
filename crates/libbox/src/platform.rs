//! Pure-Rust host `PlatformInterface` contract (`experimental/libbox/platform.go` parity) for
//! Android VpnService, Apple NetworkExtension, and desktop host integrations.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use sing_box_common::adapter::{DefaultInterfaceInfo, PlatformHooks, ProcessInfo};
use sing_box_option::protocol::TunInboundOptions;

pub const INTERFACE_TYPE_WIFI: i32 = 0;
pub const INTERFACE_TYPE_CELLULAR: i32 = 1;
pub const INTERFACE_TYPE_ETHERNET: i32 = 2;
pub const INTERFACE_TYPE_OTHER: i32 = 3;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WIFIState {
    pub ssid: String,
    pub bssid: String,
}

impl WIFIState {
    pub fn new(ssid: impl Into<String>, bssid: impl Into<String>) -> Self {
        Self {
            ssid: ssid.into(),
            bssid: bssid.into(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionOwner {
    pub user_id: i32,
    pub user_name: String,
    pub process_path: String,
    pub process_paths: Vec<String>,
    pub android_package_names: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkInterface {
    pub index: i32,
    pub mtu: i32,
    pub name: String,
    pub addresses: Vec<String>,
    pub flags: i32,
    pub interface_type: i32,
    pub dns_servers: Vec<String>,
    pub dns_search_domains: Vec<String>,
    pub gateways: Vec<String>,
    pub metered: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Notification {
    pub identifier: String,
    pub type_name: String,
    pub type_id: i32,
    pub title: String,
    pub subtitle: String,
    pub body: String,
    pub open_url: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformUser {
    pub username: String,
    pub uid: i32,
    pub gid: i32,
    pub home_dir: String,
    pub shell: String,
    pub groups: Vec<i32>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverrideOptions {
    #[serde(default)]
    pub auto_redirect: bool,
    #[serde(default)]
    pub include_package: Vec<String>,
    #[serde(default)]
    pub exclude_package: Vec<String>,
}

/// Host platform callback interface (`libbox.PlatformInterface`).
pub trait PlatformInterface: Send + Sync + 'static {
    fn use_platform_auto_detect_interface_control(&self) -> bool {
        false
    }

    fn auto_detect_interface_control(&self, _fd: i32) -> io::Result<()> {
        Ok(())
    }

    fn open_tun(&self, _options: &TunInboundOptions) -> io::Result<i32> {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "platform OpenTun not implemented",
        ))
    }

    fn find_connection_owner(
        &self,
        _ip_protocol: i32,
        _source_address: &str,
        _source_port: i32,
        _destination_address: &str,
        _destination_port: i32,
    ) -> io::Result<ConnectionOwner> {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "platform FindConnectionOwner not supported",
        ))
    }

    fn get_interfaces(&self) -> io::Result<Vec<NetworkInterface>> {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "platform GetInterfaces not supported",
        ))
    }

    fn under_network_extension(&self) -> bool {
        false
    }

    fn include_all_networks(&self) -> bool {
        false
    }

    fn read_wifi_state(&self) -> Option<WIFIState> {
        None
    }

    fn system_certificates(&self) -> Vec<String> {
        Vec::new()
    }

    fn clear_dns_cache(&self) {}

    fn send_notification(&self, _notification: &Notification) -> io::Result<()> {
        Ok(())
    }

    fn cancel_notification(&self, _identifier: &str, _type_id: i32) -> io::Result<()> {
        Ok(())
    }

    fn register_my_interface(&self, _name: &str) {}

    fn use_platform_shell(&self) -> bool {
        false
    }

    fn check_platform_shell(&self) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "platform shell disabled",
        ))
    }

    fn lookup_user(&self, _username: &str) -> io::Result<PlatformUser> {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "platform user lookup disabled",
        ))
    }

    fn tailscale_hostname(&self) -> String {
        String::new()
    }

    fn start_default_interface_monitor(
        &self,
        _listener: Arc<dyn InterfaceUpdateListener>,
    ) -> io::Result<()> {
        Ok(())
    }

    fn close_default_interface_monitor(&self) -> io::Result<()> {
        Ok(())
    }
}

/// Callback target for `PlatformInterface::start_default_interface_monitor` (`LibboxInterfaceUpdateListener`).
pub trait InterfaceUpdateListener: Send + Sync + 'static {
    fn update_default_interface(
        &self,
        interface_name: &str,
        interface_index: i32,
        is_expensive: bool,
        is_constrained: bool,
    );

    fn update_network_path(&self, _network_path: Option<&str>) {}
}

/// Bridges `Arc<dyn PlatformInterface>` + live default-interface state into `sing-box-common`'s `PlatformHooks`.
pub struct PlatformHooksBridge {
    platform: Arc<dyn PlatformInterface>,
    default_iface: RwLock<Option<DefaultInterfaceInfo>>,
}

impl PlatformHooksBridge {
    pub fn new(platform: Arc<dyn PlatformInterface>) -> Arc<Self> {
        Arc::new(Self {
            platform,
            default_iface: RwLock::new(None),
        })
    }

    pub fn start_monitor(self: &Arc<Self>) -> io::Result<()> {
        self.platform
            .start_default_interface_monitor(Arc::clone(self) as Arc<dyn InterfaceUpdateListener>)
    }

    pub fn stop_monitor(&self) {
        let _ = self.platform.close_default_interface_monitor();
        *self.default_iface.write() = None;
    }
}

impl InterfaceUpdateListener for PlatformHooksBridge {
    fn update_default_interface(
        &self,
        interface_name: &str,
        interface_index: i32,
        is_expensive: bool,
        is_constrained: bool,
    ) {
        if interface_name.is_empty() && interface_index < 0 {
            *self.default_iface.write() = None;
        } else if interface_name.starts_with("utun")
            || interface_name.starts_with("tun")
            || interface_name.starts_with("ppp")
        {
            return;
        } else {
            *self.default_iface.write() = Some(DefaultInterfaceInfo {
                name: interface_name.to_string(),
                index: if interface_index > 0 {
                    Some(interface_index as u32)
                } else {
                    None
                },
                is_expensive,
                is_constrained,
            });
        }
    }
}

impl PlatformHooks for PlatformHooksBridge {
    fn open_tun(&self, options: &TunInboundOptions) -> io::Result<i32> {
        let raw_fd = self.platform.open_tun(options)?;
        // Duplicate the host's descriptor (`NEPacketTunnelFlow` / `ParcelFileDescriptor`) so
        // `sing-tun` can close its copy on reload/stop without invalidating the host's socket.
        hiddify_net::sys_metrics::dup_fd(raw_fd)
    }

    fn use_protect_socket(&self) -> bool {
        self.platform.use_platform_auto_detect_interface_control()
    }

    fn protect_socket(&self, fd: i32) -> io::Result<()> {
        self.platform.auto_detect_interface_control(fd)
    }

    fn under_network_extension(&self) -> bool {
        self.platform.under_network_extension()
    }

    fn default_interface(&self) -> Option<DefaultInterfaceInfo> {
        let cached = self.default_iface.read().clone();
        if cached.is_some() {
            return cached;
        }
        // Fallback: inspect `get_interfaces()` for first non-utun interface if monitor hasn't fired yet.
        if let Ok(ifaces) = self.platform.get_interfaces() {
            if let Some(first) = ifaces
                .into_iter()
                .find(|i| !i.name.is_empty() && !i.name.starts_with("utun"))
            {
                return Some(DefaultInterfaceInfo {
                    name: first.name,
                    index: if first.index > 0 {
                        Some(first.index as u32)
                    } else {
                        None
                    },
                    is_expensive: first.metered,
                    is_constrained: false,
                });
            }
        }
        None
    }

    fn find_process_info(
        &self,
        network: &str,
        source: SocketAddr,
        destination: SocketAddr,
    ) -> Option<ProcessInfo> {
        let proto = if network.eq_ignore_ascii_case("udp") {
            17
        } else {
            6
        };
        let owner = self
            .platform
            .find_connection_owner(
                proto,
                &source.ip().to_string(),
                i32::from(source.port()),
                &destination.ip().to_string(),
                i32::from(destination.port()),
            )
            .ok()?;
        let process_name = std::path::Path::new(&owner.process_path)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_string();
        Some(ProcessInfo {
            process_id: 0,
            user_id: owner.user_id,
            user_name: owner.user_name,
            process_name,
            process_path: owner.process_path,
            package_names: owner.android_package_names,
        })
    }

    fn read_wifi_state(&self) -> Option<(String, String)> {
        self.platform.read_wifi_state().map(|w| (w.ssid, w.bssid))
    }

    fn clear_dns_cache(&self) {
        self.platform.clear_dns_cache();
    }
}

/// Default no-op `PlatformInterface` (`platformInterfaceStub` parity).
#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultPlatformInterface;

impl PlatformInterface for DefaultPlatformInterface {
    fn use_platform_auto_detect_interface_control(&self) -> bool {
        true
    }
}

pub fn default_platform_interface() -> Arc<dyn PlatformInterface> {
    Arc::new(DefaultPlatformInterface)
}
