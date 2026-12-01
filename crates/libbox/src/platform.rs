//! Pure-Rust host `PlatformInterface` contract (`experimental/libbox/platform.go` parity) for
//! Android VpnService, Apple NetworkExtension, and desktop host integrations.

use std::io;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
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
