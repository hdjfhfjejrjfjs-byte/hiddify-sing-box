use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub const CERTIFICATE_STORE_SYSTEM: &str = "system";
pub const CERTIFICATE_STORE_MOZILLA: &str = "mozilla";
pub const CERTIFICATE_STORE_CHROME: &str = "chrome";
pub const CERTIFICATE_STORE_NONE: &str = "none";

pub const DEFAULT_DNS_TTL: u32 = 600;
pub const DHCP_TTL: Duration = Duration::from_secs(3600);
pub const DHCP_TIMEOUT: Duration = Duration::from_secs(5);

pub const DNS_TYPE_LEGACY: &str = "legacy";
pub const DNS_TYPE_UDP: &str = "udp";
pub const DNS_TYPE_TCP: &str = "tcp";
pub const DNS_TYPE_TLS: &str = "tls";
pub const DNS_TYPE_HTTPS: &str = "https";
pub const DNS_TYPE_QUIC: &str = "quic";
pub const DNS_TYPE_HTTP3: &str = "h3";
pub const DNS_TYPE_LOCAL: &str = "local";
pub const DNS_TYPE_HOSTS: &str = "hosts";
pub const DNS_TYPE_FAKEIP: &str = "fakeip";
pub const DNS_TYPE_DHCP: &str = "dhcp";
pub const DNS_TYPE_MDNS: &str = "mdns";
pub const DNS_TYPE_TAILSCALE: &str = "tailscale";
pub const DNS_TYPE_OPENCONNECT: &str = "openconnect";
pub const DNS_TYPE_OPENVPN: &str = "openvpn";
pub const DNS_TYPE_RESOLVED: &str = "resolved";
pub const DNS_TYPE_GROUP: &str = "group";
pub const DNS_TYPE_MULTI: &str = "multi";
pub const DNS_TYPE_SDNS: &str = "sdns";

pub const DNS_GROUP_MODE_PARALLEL: &str = "parallel";
pub const DNS_GROUP_MODE_SEQUENTIAL: &str = "sequential";
pub const DNS_GROUP_MODE_STABLE: &str = "stable";
pub const DNS_GROUP_MODE_FASTEST: &str = "fastest";

pub const INSECURE_PLAINTEXT: &str = "plaintext";
pub const INSECURE_NO_CIPHER: &str = "no_cipher";
pub const INSECURE_WEAK_CIPHER: &str = "weak_cipher";
pub const INSECURE_TLS_UNVERIFIED: &str = "tls_insecure";

pub const HYSTERIA2_OBFS_TYPE_SALAMANDER: &str = "salamander";
pub const HYSTERIA2_OBFS_TYPE_GECKO: &str = "gecko";

pub const HYSTERIA2_MASQUERADE_TYPE_FILE: &str = "file";
pub const HYSTERIA2_MASQUERADE_TYPE_PROXY: &str = "proxy";
pub const HYSTERIA2_MASQUERADE_TYPE_STRING: &str = "string";

pub const PROTOCOL_TLS: &str = "tls";
pub const PROTOCOL_HTTP: &str = "http";
pub const PROTOCOL_QUIC: &str = "quic";
pub const PROTOCOL_DNS: &str = "dns";
pub const PROTOCOL_STUN: &str = "stun";
pub const PROTOCOL_BITTORRENT: &str = "bittorrent";
pub const PROTOCOL_DTLS: &str = "dtls";
pub const PROTOCOL_SSH: &str = "ssh";
pub const PROTOCOL_RDP: &str = "rdp";
pub const PROTOCOL_NTP: &str = "ntp";

pub const TYPE_TUN: &str = "tun";
pub const TYPE_REDIRECT: &str = "redirect";
pub const TYPE_TPROXY: &str = "tproxy";
pub const TYPE_DIRECT: &str = "direct";
pub const TYPE_BRIDGE: &str = "bridge";
pub const TYPE_BLOCK: &str = "block";
pub const TYPE_DNS: &str = "dns";
pub const TYPE_SOCKS: &str = "socks";
pub const TYPE_HTTP: &str = "http";
pub const TYPE_MIXED: &str = "mixed";
pub const TYPE_SHADOWSOCKS: &str = "shadowsocks";
pub const TYPE_SHADOWSOCKSR: &str = "shadowsocksr";
pub const TYPE_SNELL: &str = "snell";
pub const TYPE_VMESS: &str = "vmess";
pub const TYPE_TROJAN: &str = "trojan";
pub const TYPE_NAIVE: &str = "naive";
pub const TYPE_WIREGUARD: &str = "wireguard";
pub const TYPE_LEGACY_WIREGUARD: &str = "wireguard_legacy";
pub const TYPE_HYSTERIA: &str = "hysteria";
pub const TYPE_TOR: &str = "tor";
pub const TYPE_SSH: &str = "ssh";
pub const TYPE_SHADOWTLS: &str = "shadowtls";
pub const TYPE_ANYTLS: &str = "anytls";
pub const TYPE_VLESS: &str = "vless";
pub const TYPE_TUIC: &str = "tuic";
pub const TYPE_HYSTERIA2: &str = "hysteria2";
pub const TYPE_JUICITY: &str = "juicity";
pub const TYPE_SHADOWQUIC: &str = "shadowquic";
pub const TYPE_OPENCONNECT: &str = "openconnect";
pub const TYPE_OPENVPN_CLIENT: &str = "openvpn-client";
pub const TYPE_OPENVPN_SERVER: &str = "openvpn-server";
pub const TYPE_MASQUE_CLIENT: &str = "masque-client";
pub const TYPE_MASQUE_SERVER: &str = "masque-server";
pub const TYPE_TAILSCALE: &str = "tailscale";
pub const TYPE_TAILCAT: &str = "tailcat";
pub const TYPE_CLOUDFLARED: &str = "cloudflared";
pub const TYPE_DERP: &str = "derp";
pub const TYPE_RESOLVED: &str = "resolved";
pub const TYPE_SSM_API: &str = "ssm-api";
pub const TYPE_API: &str = "api";
pub const TYPE_CCM: &str = "ccm";
pub const TYPE_OCM: &str = "ocm";
pub const TYPE_OOM_KILLER: &str = "oom-killer";
pub const TYPE_USBIP_SERVER: &str = "usbip-server";
pub const TYPE_USBIP_CLIENT: &str = "usbip-client";
pub const TYPE_HYSTERIA_REALM: &str = "hysteria-realm";
pub const TYPE_ACME: &str = "acme";
pub const TYPE_CLOUDFLARE_ORIGIN_CA: &str = "cloudflare-origin-ca";
pub const TYPE_WARP: &str = "warp";
pub const TYPE_MIERU: &str = "mieru";
pub const TYPE_MASQUE: &str = "masque";
pub const TYPE_PSIPHON: &str = "psiphon";
pub const TYPE_TUNNEL_CLIENT: &str = "tunnel_client";
pub const TYPE_TUNNEL_SERVER: &str = "tunnel_server";
pub const TYPE_HINVALID_CONFIG: &str = "hinvalid";
pub const TYPE_HLAZY: &str = "hlazy";
pub const TYPE_XRAY: &str = "xray";
pub const TYPE_CUSTOM: &str = "custom";
pub const TYPE_AWG: &str = "awg";
pub const TYPE_BALANCER: &str = "balancer";
pub const TYPE_FALLBACK: &str = "fallback";
pub const TYPE_SUDOKU: &str = "sudoku";
pub const TYPE_BOND: &str = "bond";
pub const TYPE_CALL: &str = "call";
pub const TYPE_DNSTT: &str = "dnstt";
pub const TYPE_GOOSE_RELAY: &str = "gooserelay";
pub const TYPE_MASTER_DNS: &str = "masterdns";
pub const TYPE_SOAR: &str = "soar";
pub const TYPE_TRUST_TUNNEL: &str = "trusttunnel";
pub const TYPE_SELECTOR: &str = "selector";
pub const TYPE_URLTEST: &str = "urltest";

pub const DISPLAY_WARP_WIREGUARD: &str = "WARP · WG";
pub const DISPLAY_WARP_AWG: &str = "WARP · AWG";
pub const DISPLAY_WARP_MASQUE: &str = "WARP · MASQUE";
pub const DISPLAY_WARP_AUTO: &str = "WARP · Auto";

pub fn proxy_display_name(proxy_type: &str) -> &'static str {
    match proxy_type {
        TYPE_TUN => "TUN",
        TYPE_REDIRECT => "Redirect",
        TYPE_TPROXY => "TProxy",
        TYPE_DIRECT => "Direct",
        TYPE_BRIDGE => "Bridge",
        TYPE_BLOCK => "Block",
        TYPE_DNS => "DNS",
        TYPE_SOCKS => "SOCKS",
        TYPE_HTTP => "HTTP",
        TYPE_MIXED => "Mixed",
        TYPE_SHADOWSOCKS => "Shadowsocks",
        TYPE_SHADOWSOCKSR => "ShadowsocksR",
        TYPE_SNELL => "Snell",
        TYPE_VMESS => "VMess",
        TYPE_TROJAN => "Trojan",
        TYPE_NAIVE => "Naive",
        TYPE_WIREGUARD | TYPE_LEGACY_WIREGUARD => "WireGuard",
        TYPE_HYSTERIA => "Hysteria",
        TYPE_TOR => "Tor",
        TYPE_SSH => "SSH",
        TYPE_SHADOWTLS => "ShadowTLS",
        TYPE_ANYTLS => "AnyTLS",
        TYPE_VLESS => "VLESS",
        TYPE_TUIC => "TUIC",
        TYPE_HYSTERIA2 => "Hysteria2",
        TYPE_JUICITY => "Juicity",
        TYPE_SHADOWQUIC => "ShadowQUIC",
        TYPE_OPENCONNECT => "OpenConnect",
        TYPE_OPENVPN_CLIENT | TYPE_OPENVPN_SERVER => "OpenVPN",
        TYPE_MASQUE_CLIENT | TYPE_MASQUE_SERVER | TYPE_MASQUE => "MASQUE",
        TYPE_TAILSCALE => "Tailscale",
        TYPE_TAILCAT => "Tailcat",
        TYPE_CLOUDFLARED => "Cloudflared",
        TYPE_WARP => "WARP",
        TYPE_MIERU => "Mieru",
        TYPE_PSIPHON => "Psiphon",
        TYPE_HINVALID_CONFIG => "Invalid",
        TYPE_XRAY => "xray",
        TYPE_CUSTOM => "custom",
        TYPE_TUNNEL_CLIENT => "Tunnel Client",
        TYPE_TUNNEL_SERVER => "Tunnel Server",
        TYPE_AWG => "Awg",
        TYPE_BALANCER => "Balancer",
        TYPE_FALLBACK => "Fallback",
        TYPE_SUDOKU => "Sudoku",
        TYPE_BOND => "Bond",
        TYPE_CALL => "Call",
        TYPE_DNSTT => "DNSTT",
        TYPE_GOOSE_RELAY => "GooseRelay",
        TYPE_MASTER_DNS => "MasterDNS",
        TYPE_SOAR => "Soar",
        TYPE_TRUST_TUNNEL => "TrustTunnel",
        TYPE_SELECTOR => "Selector",
        TYPE_URLTEST => "URLTest",
        _ => "Unknown",
    }
}

pub const DEFAULT_BROWSER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/144.0.0.0 Safari/537.36";

pub const URLTEST_MODE_FAILOVER: &str = "failover";

pub const RULE_TYPE_DEFAULT: &str = "default";
pub const RULE_TYPE_LOGICAL: &str = "logical";

pub const LOGICAL_TYPE_AND: &str = "and";
pub const LOGICAL_TYPE_OR: &str = "or";

pub const RULE_SET_TYPE_INLINE: &str = "inline";
pub const RULE_SET_TYPE_LOCAL: &str = "local";
pub const RULE_SET_TYPE_REMOTE: &str = "remote";
pub const RULE_SET_FORMAT_SOURCE: &str = "source";
pub const RULE_SET_FORMAT_BINARY: &str = "binary";
pub const RULE_SET_TAG_PLACEHOLDER: &str = "{tag}";
pub const RULE_SET_VERSION_CURRENT: u8 = 5;

pub const RULE_ACTION_ROUTE: &str = "route";
pub const RULE_ACTION_ROUTE_OPTIONS: &str = "route-options";
pub const RULE_ACTION_EVALUATE: &str = "evaluate";
pub const RULE_ACTION_RESPOND: &str = "respond";
pub const RULE_ACTION_BYPASS: &str = "bypass";
pub const RULE_ACTION_REJECT: &str = "reject";
pub const RULE_ACTION_HIJACK_DNS: &str = "hijack-dns";
pub const RULE_ACTION_SNIFF: &str = "sniff";
pub const RULE_ACTION_RESOLVE: &str = "resolve";
pub const RULE_ACTION_PREDEFINED: &str = "predefined";

pub const REJECT_METHOD_DEFAULT: &str = "default";
pub const REJECT_METHOD_DROP: &str = "drop";
pub const REJECT_METHOD_REPLY: &str = "reply";

pub const MBPS_TO_BPS: u64 = 125_000;

pub const TCP_KEEP_ALIVE_INITIAL: Duration = Duration::from_secs(300);
pub const TCP_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(75);
pub const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
pub const TCP_TIMEOUT: Duration = Duration::from_secs(15);
pub const READ_PAYLOAD_TIMEOUT: Duration = Duration::from_millis(300);
pub const DNS_TIMEOUT: Duration = Duration::from_secs(10);
pub const UDP_TIMEOUT: Duration = Duration::from_secs(300);
pub const ICMP_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_URLTEST_INTERVAL: Duration = Duration::from_secs(180);
pub const DEFAULT_URLTEST_IDLE_TIMEOUT: Duration = Duration::from_secs(1800);
pub const START_TIMEOUT: Duration = Duration::from_secs(10);
pub const STOP_TIMEOUT: Duration = Duration::from_secs(5);
pub const TLS_FRAGMENT_FALLBACK_DELAY: Duration = Duration::from_millis(500);

pub const V2RAY_TRANSPORT_HTTP: &str = "http";
pub const V2RAY_TRANSPORT_WS: &str = "ws";
pub const V2RAY_TRANSPORT_QUIC: &str = "quic";
pub const V2RAY_TRANSPORT_GRPC: &str = "grpc";
pub const V2RAY_TRANSPORT_HTTPUPGRADE: &str = "httpupgrade";
pub const V2RAY_TRANSPORT_XHTTP: &str = "xhttp";
pub const V2RAY_TRANSPORT_RAW: &str = "raw";
pub const V2RAY_TRANSPORT_KCP: &str = "mkcp";
pub const V2RAY_TRANSPORT_KCP_ALIAS: &str = "kcp";
pub const V2RAY_TRANSPORT_XDRIVE: &str = "xdrive";

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WARPConfigAddresses {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub v4: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub v6: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WARPConfigInterface {
    #[serde(default)]
    pub addresses: WARPConfigInterfaceAddressesOrEmpty,
}

pub type WARPConfigInterfaceAddressesOrEmpty = WARPConfigAddresses;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WARPConfigEndpoint {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub v4: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub v6: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub host: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<u16>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WARPConfigPeer {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub public_key: String,
    #[serde(default)]
    pub endpoint: WARPConfigEndpoint,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WARPConfig {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub private_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface: Option<WARPConfigInterface>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub peers: Vec<WARPConfigPeer>,
}

pub fn find_resource_path(name: &str) -> (PathBuf, bool) {
    let direct = Path::new(name);
    if direct.is_file() {
        return (direct.to_path_buf(), true);
    }
    let mut dirs = vec![PathBuf::from(".")];
    if let Ok(home) = std::env::var("HOME") {
        if !home.is_empty() {
            dirs.push(PathBuf::from(&home));
            dirs.push(PathBuf::from(&home).join(".config"));
            dirs.push(PathBuf::from(&home).join(".cache"));
            dirs.push(PathBuf::from(&home).join(".local/share"));
        }
    }
    #[cfg(unix)]
    {
        dirs.push(PathBuf::from("/etc"));
        dirs.push(PathBuf::from("/usr/share"));
        dirs.push(PathBuf::from("/usr/local/etc"));
        dirs.push(PathBuf::from("/usr/local/share"));
    }
    for d in dirs {
        let p1 = d.join("sing-box").join(name);
        if p1.is_file() {
            return (p1, true);
        }
        let p2 = d.join(name);
        if p2.is_file() {
            return (p2, true);
        }
    }
    (direct.to_path_buf(), false)
}
