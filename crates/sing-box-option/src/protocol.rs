use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};

use ipnet::IpNet;
use serde::de::{self, Deserializer};
use serde::ser::Serializer;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::badoption::{
    AwgRange, DomainResolveOptions, DomainStrategy, FwMark, GoDuration, HttpHeaderMap,
    InterfaceType, Listable, MemoryBytes, NetworkList, NetworkStrategy, ReservedBytes,
    SmartPoolOptions, UDPNATBehavior, UDPOverTCPOptions, is_false, is_zero_f64, is_zero_i32,
    is_zero_i64, is_zero_u8, is_zero_u16, is_zero_u32, is_zero_u64,
};
use crate::constant::{
    HYSTERIA2_MASQUERADE_TYPE_FILE, HYSTERIA2_MASQUERADE_TYPE_PROXY,
    HYSTERIA2_MASQUERADE_TYPE_STRING, HYSTERIA2_OBFS_TYPE_GECKO, HYSTERIA2_OBFS_TYPE_SALAMANDER,
    TYPE_ACME, TYPE_ANYTLS, TYPE_API, TYPE_AWG, TYPE_BALANCER, TYPE_BLOCK, TYPE_BOND, TYPE_BRIDGE,
    TYPE_CALL, TYPE_CCM, TYPE_CLOUDFLARE_ORIGIN_CA, TYPE_CLOUDFLARED, TYPE_CUSTOM, TYPE_DERP,
    TYPE_DIRECT, TYPE_DNS, TYPE_DNSTT, TYPE_FALLBACK, TYPE_GOOSE_RELAY, TYPE_HINVALID_CONFIG,
    TYPE_HTTP, TYPE_HYSTERIA, TYPE_HYSTERIA_REALM, TYPE_HYSTERIA2, TYPE_JUICITY,
    TYPE_SHADOWQUIC,
    TYPE_LEGACY_WIREGUARD, TYPE_MASQUE, TYPE_MASQUE_CLIENT, TYPE_MASQUE_SERVER, TYPE_MASTER_DNS,
    TYPE_MIERU, TYPE_MIXED, TYPE_NAIVE, TYPE_OCM, TYPE_OOM_KILLER, TYPE_OPENCONNECT,
    TYPE_OPENVPN_CLIENT, TYPE_OPENVPN_SERVER, TYPE_PSIPHON, TYPE_REDIRECT, TYPE_RESOLVED,
    TYPE_SELECTOR, TYPE_SHADOWSOCKS, TYPE_SHADOWSOCKSR, TYPE_SHADOWTLS, TYPE_SNELL, TYPE_SOAR,
    TYPE_SOCKS, TYPE_SSH, TYPE_SSM_API, TYPE_SUDOKU, TYPE_TAILCAT, TYPE_TAILSCALE, TYPE_TOR,
    TYPE_TPROXY, TYPE_TROJAN, TYPE_TRUST_TUNNEL, TYPE_TUIC, TYPE_TUN, TYPE_TUNNEL_CLIENT,
    TYPE_TUNNEL_SERVER, TYPE_URLTEST, TYPE_USBIP_CLIENT, TYPE_USBIP_SERVER, TYPE_VLESS, TYPE_VMESS,
    TYPE_WARP, TYPE_WIREGUARD, TYPE_XRAY, WARPConfigInterface, WARPConfigPeer,
};
use crate::tls::{
    InboundTLSOptions, OutboundECHOptions, OutboundTLSOptions, TLSFragmentOptions,
    migrate_tls_fragment,
};
use crate::transport::{
    FinalMaskOptions, InboundMultiplexOptions, OutboundMultiplexOptions, V2RayTransportOptions,
};

pub const LEGACY_INBOUND_FIELDS_MSG: &str = "legacy inbound fields are deprecated in sing-box 1.11.0 and removed in sing-box 1.13.0, checkout migration: https://sing-box.sagernet.org/migration/#migrate-legacy-inbound-fields-to-rule-actions";
pub const LEGACY_DNS_OUTBOUND_MSG: &str =
    "dns outbound is deprecated in sing-box 1.11.0 and removed in sing-box 1.13.0, use rule actions instead";
pub const LEGACY_DIRECT_OVERRIDE_MSG: &str = "destination override fields in direct outbound are deprecated in sing-box 1.11.0 and removed in sing-box 1.13.0, use route options instead";

const DIALER_KEYS: &[&str] = &[
    "detour",
    "finalmask",
    "tls_fragment",
    "bind_interface",
    "inet4_bind_address",
    "inet6_bind_address",
    "bind_address_no_port",
    "protect_path",
    "routing_mark",
    "reuse_addr",
    "netns",
    "connect_timeout",
    "tcp_fast_open",
    "tcp_multi_path",
    "disable_tcp_keep_alive",
    "tcp_keep_alive",
    "tcp_keep_alive_interval",
    "udp_fragment",
    "domain_resolver",
    "network_strategy",
    "network_type",
    "fallback_network_type",
    "fallback_delay",
    "domain_strategy",
];

const SERVER_KEYS: &[&str] = &["server", "server_port"];

const LISTEN_KEYS: &[&str] = &[
    "listen",
    "listen_port",
    "bind_interface",
    "routing_mark",
    "reuse_addr",
    "netns",
    "disable_tcp_keep_alive",
    "tcp_keep_alive",
    "tcp_keep_alive_interval",
    "tcp_fast_open",
    "tcp_multi_path",
    "udp_fragment",
    "udp_timeout",
    "detour",
    "proxy_protocol",
    "proxy_protocol_accept_no_header",
    "sniff",
    "sniff_override_destination",
    "sniff_timeout",
    "domain_strategy",
    "udp_disable_domain_unmapping",
];

fn extract_keys(
    src: &mut Map<String, Value>,
    keys: &[&str],
    exclude: &[&str],
) -> Map<String, Value> {
    let mut out = Map::new();
    for &k in keys {
        if exclude.contains(&k) {
            continue;
        }
        if let Some(v) = src.remove(k) {
            out.insert(k.to_string(), v);
        }
    }
    out
}

fn merge_into(dst: &mut Map<String, Value>, v: Value) {
    if let Value::Object(m) = v {
        for (k, val) in m {
            dst.insert(k, val);
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthUser {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub username: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub password: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerOptions {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub server: String,
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub server_port: u16,
}

impl ServerOptions {
    pub fn is_domain(&self) -> bool {
        !self.server.is_empty() && self.server.parse::<IpAddr>().is_err()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DialerOptions {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detour: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finalmask: Option<FinalMaskOptions>,
    #[serde(default, skip_serializing_if = "TLSFragmentOptions::is_empty")]
    pub tls_fragment: TLSFragmentOptions,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub bind_interface: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inet4_bind_address: Option<IpAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inet6_bind_address: Option<IpAddr>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub bind_address_no_port: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub protect_path: String,
    #[serde(default, skip_serializing_if = "is_zero_fwmark")]
    pub routing_mark: FwMark,
    #[serde(default, skip_serializing_if = "is_false")]
    pub reuse_addr: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub netns: String,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub connect_timeout: GoDuration,
    #[serde(default, skip_serializing_if = "is_false")]
    pub tcp_fast_open: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub tcp_multi_path: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub disable_tcp_keep_alive: bool,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub tcp_keep_alive: GoDuration,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub tcp_keep_alive_interval: GoDuration,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_fragment: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain_resolver: Option<DomainResolveOptions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_strategy: Option<NetworkStrategy>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub network_type: Listable<InterfaceType>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub fallback_network_type: Listable<InterfaceType>,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub fallback_delay: GoDuration,
    #[serde(default, skip_serializing_if = "DomainStrategy::is_default")]
    pub domain_strategy: DomainStrategy,
}

const fn is_zero_fwmark(m: &FwMark) -> bool {
    m.0 == 0
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListenOptions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen: Option<IpAddr>,
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub listen_port: u16,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub bind_interface: String,
    #[serde(default, skip_serializing_if = "is_zero_fwmark")]
    pub routing_mark: FwMark,
    #[serde(default, skip_serializing_if = "is_false")]
    pub reuse_addr: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub netns: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub disable_tcp_keep_alive: bool,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub tcp_keep_alive: GoDuration,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub tcp_keep_alive_interval: GoDuration,
    #[serde(default, skip_serializing_if = "is_false")]
    pub tcp_fast_open: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub tcp_multi_path: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_fragment: Option<bool>,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub udp_timeout: GoDuration,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detour: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub proxy_protocol: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub proxy_protocol_accept_no_header: bool,
    // Deprecated legacy inbound fields (rejected when non-empty on ListenOptions)
    #[serde(default, skip_serializing_if = "is_false")]
    pub sniff: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub sniff_override_destination: bool,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub sniff_timeout: GoDuration,
    #[serde(default, skip_serializing_if = "DomainStrategy::is_default")]
    pub domain_strategy: DomainStrategy,
    #[serde(default, skip_serializing_if = "is_false")]
    pub udp_disable_domain_unmapping: bool,
}

impl ListenOptions {
    pub fn has_legacy_inbound_fields(&self) -> bool {
        self.sniff
            || self.sniff_override_destination
            || !self.sniff_timeout.is_zero()
            || !self.domain_strategy.is_default()
            || self.udp_disable_domain_unmapping
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HTTP2Options {
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub idle_timeout: GoDuration,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub keep_alive_period: GoDuration,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream_receive_window: Option<MemoryBytes>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection_receive_window: Option<MemoryBytes>,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub max_concurrent_streams: i32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QUICOptions {
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub idle_timeout: GoDuration,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub keep_alive_period: GoDuration,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream_receive_window: Option<MemoryBytes>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection_receive_window: Option<MemoryBytes>,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub max_concurrent_streams: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub initial_packet_size: i32,
    #[serde(default, skip_serializing_if = "is_false")]
    pub disable_path_mtu_discovery: bool,
}

const QUIC_KEYS: &[&str] = &[
    "idle_timeout",
    "keep_alive_period",
    "stream_receive_window",
    "connection_receive_window",
    "max_concurrent_streams",
    "initial_packet_size",
    "disable_path_mtu_discovery",
];

// ============================================================================
// HInvalid & HLazy Options
// ============================================================================

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HInvalidOptions {
    pub raw_config: Value,
    pub original_type: String,
    pub err: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct HLazyOptions {
    pub original_type: String,
    pub outbound: Option<Box<OutboundSpecific>>,
    pub endpoint: Option<Box<EndpointSpecific>>,
    pub held_outbound: Option<Box<OutboundSpecific>>,
    pub held_endpoint: Option<Box<EndpointSpecific>>,
    pub dependencies: Vec<String>,
}

// ============================================================================
// Edge Search, WARP, AmneziaWG & MASQUE Shared Options
// ============================================================================

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EdgeSearchOptions {
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub search_timeout: GoDuration,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub deep_concurrency: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub block_bits_ipv4: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub block_bits_ipv6: i32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WARPScannerOptions {
    #[serde(default, skip_serializing_if = "is_false")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub ports: Listable<u16>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub cidrs: Listable<IpNet>,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub max_rtt: GoDuration,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub timeout: GoDuration,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub count: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub concurrency: i32,
    #[serde(default, skip_serializing_if = "is_false")]
    pub search_noise: bool,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub noise_presets: Listable<String>,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub search_timeout: GoDuration,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub deep_concurrency: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub block_bits_ipv4: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub block_bits_ipv6: i32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PsiphonScannerOptions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub cidrs: Listable<IpNet>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub server_names: Listable<String>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub sets: Listable<String>,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub max_rtt: GoDuration,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub timeout: GoDuration,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub count: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub concurrency: i32,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub search_timeout: GoDuration,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub deep_concurrency: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub block_bits_ipv4: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub block_bits_ipv6: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub candidates: i32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireGuardNoiseOptions {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub count: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub packet: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub delay: String,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub packets: Listable<Value>,
}

impl WireGuardNoiseOptions {
    pub fn is_empty(&self) -> bool {
        self.count.is_empty()
            && self.packet.is_empty()
            && self.delay.is_empty()
            && self.packets.is_empty()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AwgOptions {
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub jc: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub jmin: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub jmax: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub s1: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub s2: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub s3: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub s4: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub h1: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub h2: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub h3: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub h4: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub i1: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub i2: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub i3: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub i4: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub i5: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub header_protection_key: String,
    #[serde(default, skip_serializing_if = "AwgRange::is_empty")]
    pub content_padding_addition: AwgRange,
    #[serde(default, skip_serializing_if = "AwgRange::is_empty")]
    pub rekey_after_time: AwgRange,
    #[serde(default, skip_serializing_if = "AwgRange::is_empty")]
    pub rekey_timeout: AwgRange,
    #[serde(default, skip_serializing_if = "AwgRange::is_empty")]
    pub reject_after_time: AwgRange,
    #[serde(default, skip_serializing_if = "AwgRange::is_empty")]
    pub keepalive_timeout: AwgRange,
    #[serde(default, skip_serializing_if = "AwgRange::is_empty")]
    pub max_handshake_attempts: AwgRange,
    #[serde(default, skip_serializing_if = "is_false")]
    pub random_trailers: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub disable_cookies: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ip: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ib: String,
}

impl AwgOptions {
    pub fn is_available(&self) -> bool {
        *self != Self::default()
    }

    pub fn reserved_message_types(&self) -> Result<[u8; 4], String> {
        if self.s1 != 0 || self.s2 != 0 || self.s3 != 0 || self.s4 != 0 {
            return Err(
                "reserved needs s1-s4 to be 0: the padding would come where the reserved bytes go"
                    .into(),
            );
        }
        if !self.header_protection_key.is_empty() {
            return Err("reserved does not work with header_protection_key".into());
        }
        let mut types = [0u8; 4];
        for (i, h) in [&self.h1, &self.h2, &self.h3, &self.h4].into_iter().enumerate() {
            let val = if h.is_empty() {
                (i + 1) as u32
            } else {
                let parsed: u32 = h.parse().map_err(|_| {
                    format!("reserved needs h1-h4 to be numbers from 1 to 255, not {h:?}")
                })?;
                if parsed == 0 || parsed > 255 {
                    return Err(format!(
                        "reserved needs h1-h4 to be numbers from 1 to 255, not {h:?}"
                    ));
                }
                parsed
            };
            types[i] = val as u8;
        }
        Ok(types)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MASQUEDeviceOptions {
    pub private_key: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub endpoint_public_key: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ipv4: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ipv6: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub endpoint_v4: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub endpoint_v6: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub endpoint_h2_v4: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub endpoint_h2_v6: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub license: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MASQUEOutboundTLSOptions {
    #[serde(default, skip_serializing_if = "is_false")]
    pub insecure: bool,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub certificate_public_key_sha256: Listable<String>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub cipher_suites: Listable<String>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub curve_preferences: Listable<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub fragment: bool,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub fragment_fallback_delay: GoDuration,
    #[serde(default, skip_serializing_if = "is_false")]
    pub record_fragment: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub kernel_tx: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub kernel_rx: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ech: Option<OutboundECHOptions>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloudflareProfile {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub auth_token: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub private_key: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub recreate: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detour: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub license: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WARPMASQUEOptions {
    #[serde(default, skip_serializing_if = "is_false")]
    pub enabled: bool,
    #[serde(default)]
    pub tls: MASQUEOutboundTLSOptions,
    #[serde(default, skip_serializing_if = "is_false")]
    pub use_ipv6: bool,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub udp_keepalive_period: GoDuration,
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub udp_initial_packet_size: u16,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub reconnect_delay: GoDuration,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub vhttp: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub server_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<MASQUEDeviceOptions>,
}

impl WARPMASQUEOptions {
    pub fn is_enabled(&self) -> bool {
        self.enabled || *self != Self::default()
    }
}

// ============================================================================
// Inbound Options Structs
// ============================================================================

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TunPlatformHTTPProxyOptions {
    #[serde(default, skip_serializing_if = "is_false")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub server: String,
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub server_port: u16,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub bypass_domain: Listable<String>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub match_domain: Listable<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TunPlatformOptions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_proxy: Option<TunPlatformHTTPProxyOptions>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TunInboundOptions {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub interface_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub netns: String,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub mtu: u32,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub address: Listable<IpNet>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub dns_mode: String,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub dns_address: Listable<IpAddr>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub auto_route: bool,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub iproute2_table_index: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub iproute2_rule_index: i32,
    #[serde(default, skip_serializing_if = "is_false")]
    pub auto_redirect: bool,
    #[serde(default, skip_serializing_if = "is_zero_fwmark")]
    pub auto_redirect_input_mark: FwMark,
    #[serde(default, skip_serializing_if = "is_zero_fwmark")]
    pub auto_redirect_output_mark: FwMark,
    #[serde(default, skip_serializing_if = "is_zero_fwmark")]
    pub auto_redirect_reset_mark: FwMark,
    #[serde(default, skip_serializing_if = "is_zero_fwmark")]
    pub auto_redirect_tproxy_mark: FwMark,
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub auto_redirect_nfqueue: u16,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub auto_redirect_iproute2_fallback_rule_index: i32,
    #[serde(default, skip_serializing_if = "is_false")]
    pub exclude_mptcp: bool,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub loopback_address: Listable<IpAddr>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub strict_route: bool,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub route_address: Listable<IpNet>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub route_address_set: Listable<String>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub route_exclude_address: Listable<IpNet>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub route_exclude_address_set: Listable<String>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub include_interface: Listable<String>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub exclude_interface: Listable<String>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub include_uid: Listable<u32>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub include_uid_range: Listable<String>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub exclude_uid: Listable<u32>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub exclude_uid_range: Listable<String>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub include_android_user: Listable<i32>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub include_package: Listable<String>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub exclude_package: Listable<String>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub include_mac_address: Listable<String>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub exclude_mac_address: Listable<String>,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub udp_timeout: GoDuration,
    #[serde(default, skip_serializing_if = "UDPNATBehavior::is_default")]
    pub udp_mapping: UDPNATBehavior,
    #[serde(default, skip_serializing_if = "UDPNATBehavior::is_default")]
    pub udp_filtering: UDPNATBehavior,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub udp_nat_max: u32,
    #[serde(default, skip_serializing_if = "is_false")]
    pub multi_queue: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<TunPlatformOptions>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub stack: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub gso: bool,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub inet4_address: Listable<IpNet>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub inet6_address: Listable<IpNet>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub inet4_route_address: Listable<IpNet>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub inet6_route_address: Listable<IpNet>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub inet4_route_exclude_address: Listable<IpNet>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub inet6_route_exclude_address: Listable<IpNet>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub endpoint_independent_nat: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub sniff: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub sniff_override_destination: bool,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub sniff_timeout: GoDuration,
    #[serde(default, skip_serializing_if = "DomainStrategy::is_default")]
    pub domain_strategy: DomainStrategy,
    #[serde(default, skip_serializing_if = "is_false")]
    pub udp_disable_domain_unmapping: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedirectInboundOptions {
    #[serde(skip)]
    pub listen: ListenOptions,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TProxyInboundOptions {
    #[serde(skip)]
    pub listen: ListenOptions,
    #[serde(default, skip_serializing_if = "NetworkList::is_empty")]
    pub network: NetworkList,
    #[serde(default, skip_serializing_if = "UDPNATBehavior::is_default")]
    pub udp_mapping: UDPNATBehavior,
    #[serde(default, skip_serializing_if = "UDPNATBehavior::is_default")]
    pub udp_filtering: UDPNATBehavior,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub udp_nat_max: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectInboundOptions {
    #[serde(skip)]
    pub listen: ListenOptions,
    #[serde(default, skip_serializing_if = "NetworkList::is_empty")]
    pub network: NetworkList,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub override_address: String,
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub override_port: u16,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SocksInboundOptions {
    #[serde(skip)]
    pub listen: ListenOptions,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<AuthUser>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain_resolver: Option<DomainResolveOptions>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HTTPMixedInboundOptions {
    #[serde(skip)]
    pub listen: ListenOptions,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<AuthUser>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain_resolver: Option<DomainResolveOptions>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub set_system_proxy: bool,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub version: Listable<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<InboundTLSOptions>,
    #[serde(skip)]
    pub quic: QUICOptions,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowsocksUser {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    pub password: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowsocksDestination {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    pub password: String,
    #[serde(default)]
    pub server: String,
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub server_port: u16,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowsocksInboundOptions {
    #[serde(skip)]
    pub listen: ListenOptions,
    #[serde(default, skip_serializing_if = "NetworkList::is_empty")]
    pub network: NetworkList,
    pub method: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub password: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<ShadowsocksUser>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub destinations: Vec<ShadowsocksDestination>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multiplex: Option<InboundMultiplexOptions>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub managed: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub obfs_mode: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub obfs_host: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub obfs_fallback: Option<ServerOptions>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VMessUser {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    pub uuid: String,
    #[serde(rename = "alterId", default, skip_serializing_if = "is_zero_i32")]
    pub alter_id: i32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VMessInboundOptions {
    #[serde(skip)]
    pub listen: ListenOptions,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<VMessUser>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<InboundTLSOptions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multiplex: Option<InboundMultiplexOptions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<V2RayTransportOptions>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VLESSUser {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    pub uuid: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub flow: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VLESSInboundOptions {
    #[serde(skip)]
    pub listen: ListenOptions,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<VLESSUser>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub decryption: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<InboundTLSOptions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multiplex: Option<InboundMultiplexOptions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<V2RayTransportOptions>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrojanUser {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    pub password: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrojanInboundOptions {
    #[serde(skip)]
    pub listen: ListenOptions,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<TrojanUser>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<InboundTLSOptions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback: Option<ServerOptions>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub fallback_for_alpn: BTreeMap<String, ServerOptions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multiplex: Option<InboundMultiplexOptions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<V2RayTransportOptions>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NaiveInboundOptions {
    #[serde(skip)]
    pub listen: ListenOptions,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<AuthUser>,
    #[serde(default, skip_serializing_if = "NetworkList::is_empty")]
    pub network: NetworkList,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub quic_congestion_control: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<InboundTLSOptions>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HysteriaUser {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(default, skip_serializing_if = "ReservedBytes::is_empty")]
    pub auth: ReservedBytes,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub auth_str: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HysteriaInboundOptions {
    #[serde(skip)]
    pub listen: ListenOptions,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub up: Option<MemoryBytes>,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub up_mbps: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub down: Option<MemoryBytes>,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub down_mbps: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub obfs: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<HysteriaUser>,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub recv_window_conn: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub recv_window_client: u64,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub max_conn_client: i32,
    #[serde(default, skip_serializing_if = "is_false")]
    pub disable_mtu_discovery: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<InboundTLSOptions>,
    #[serde(skip)]
    pub quic: QUICOptions,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hysteria2Obfs {
    #[serde(rename = "type", default, skip_serializing_if = "String::is_empty")]
    pub obfs_type: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub password: String,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub min_packet_size: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub max_packet_size: i32,
}

impl Hysteria2Obfs {
    pub fn validate(&self) -> Result<(), String> {
        match self.obfs_type.as_str() {
            HYSTERIA2_OBFS_TYPE_SALAMANDER | HYSTERIA2_OBFS_TYPE_GECKO => Ok(()),
            other => Err(format!("unknown obfs type: {other}")),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Hysteria2Masquerade {
    pub masquerade_type: String,
    pub directory: String,
    pub url: String,
    pub rewrite_host: bool,
    pub status_code: i32,
    pub headers: HttpHeaderMap,
    pub content: String,
}

impl Serialize for Hysteria2Masquerade {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut m = Map::new();
        m.insert("type".into(), Value::String(self.masquerade_type.clone()));
        match self.masquerade_type.as_str() {
            HYSTERIA2_MASQUERADE_TYPE_FILE => {
                m.insert("directory".into(), Value::String(self.directory.clone()));
            }
            HYSTERIA2_MASQUERADE_TYPE_PROXY => {
                m.insert("url".into(), Value::String(self.url.clone()));
                if self.rewrite_host {
                    m.insert("rewrite_host".into(), Value::Bool(true));
                }
            }
            HYSTERIA2_MASQUERADE_TYPE_STRING => {
                if self.status_code != 0 {
                    m.insert("status_code".into(), Value::from(self.status_code));
                }
                if !self.headers.is_empty() {
                    m.insert(
                        "headers".into(),
                        serde_json::to_value(&self.headers).map_err(serde::ser::Error::custom)?,
                    );
                }
                m.insert("content".into(), Value::String(self.content.clone()));
            }
            _ => {}
        }
        Value::Object(m).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Hysteria2Masquerade {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let v = Value::deserialize(deserializer)?;
        if let Some(s) = v.as_str() {
            let parsed = url::Url::parse(s)
                .map_err(|e| de::Error::custom(format!("invalid masquerade URL: {e}")))?;
            return match parsed.scheme() {
                "file" => Ok(Self {
                    masquerade_type: HYSTERIA2_MASQUERADE_TYPE_FILE.into(),
                    directory: parsed.path().into(),
                    ..Default::default()
                }),
                "http" | "https" => Ok(Self {
                    masquerade_type: HYSTERIA2_MASQUERADE_TYPE_PROXY.into(),
                    url: s.into(),
                    ..Default::default()
                }),
                other => Err(de::Error::custom(format!(
                    "unknown masquerade URL scheme: {other}"
                ))),
            };
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            #[serde(rename = "type")]
            masquerade_type: String,
            #[serde(default)]
            directory: String,
            #[serde(default)]
            url: String,
            #[serde(default)]
            rewrite_host: bool,
            #[serde(default)]
            status_code: i32,
            #[serde(default)]
            headers: HttpHeaderMap,
            #[serde(default)]
            content: String,
        }
        let r: Raw = serde_json::from_value(v).map_err(de::Error::custom)?;
        match r.masquerade_type.as_str() {
            HYSTERIA2_MASQUERADE_TYPE_FILE
            | HYSTERIA2_MASQUERADE_TYPE_PROXY
            | HYSTERIA2_MASQUERADE_TYPE_STRING => Ok(Self {
                masquerade_type: r.masquerade_type,
                directory: r.directory,
                url: r.url,
                rewrite_host: r.rewrite_host,
                status_code: r.status_code,
                headers: r.headers,
                content: r.content,
            }),
            other => Err(de::Error::custom(format!(
                "unknown masquerade type: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hysteria2User {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub password: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hysteria2InboundOptions {
    #[serde(skip)]
    pub listen: ListenOptions,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub up_mbps: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub down_mbps: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub obfs: Option<Hysteria2Obfs>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<Hysteria2User>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub ignore_client_bandwidth: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<InboundTLSOptions>,
    #[serde(skip)]
    pub quic: QUICOptions,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub masquerade: Option<Hysteria2Masquerade>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub bbr_profile: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub brutal_debug: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub realm: Option<Value>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TUICUser {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub uuid: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub password: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TUICInboundOptions {
    #[serde(skip)]
    pub listen: ListenOptions,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<TUICUser>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub congestion_control: String,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub auth_timeout: GoDuration,
    #[serde(default, skip_serializing_if = "is_false")]
    pub zero_rtt_handshake: bool,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub heartbeat: GoDuration,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<InboundTLSOptions>,
    #[serde(skip)]
    pub quic: QUICOptions,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JuicityUser {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub uuid: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub password: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JuicityInboundOptions {
    #[serde(skip)]
    pub listen: ListenOptions,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<JuicityUser>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub congestion_control: String,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub auth_timeout: GoDuration,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<InboundTLSOptions>,
    #[serde(skip)]
    pub quic: QUICOptions,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowQUICUser {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub username: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub password: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowQUICJLSUpstream {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub address: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub server_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detour: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowQUICInboundOptions {
    #[serde(skip)]
    pub listen: ListenOptions,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<ShadowQUICUser>,
    #[serde(default)]
    pub jls_upstream: ShadowQUICJLSUpstream,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub alpn: Listable<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub congestion_control: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub zero_rtt_handshake: bool,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub idle_timeout: GoDuration,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnyTLSInboundOptions {
    #[serde(skip)]
    pub listen: ListenOptions,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<InboundTLSOptions>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<TrojanUser>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub padding_scheme: Listable<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowTLSHandshakeOptions {
    #[serde(flatten)]
    pub server: ServerOptions,
    #[serde(flatten)]
    pub dialer: DialerOptions,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowTLSInboundOptions {
    #[serde(skip)]
    pub listen: ListenOptions,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub version: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub password: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<Hysteria2User>,
    #[serde(default)]
    pub handshake: ShadowTLSHandshakeOptions,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub handshake_for_server_name: BTreeMap<String, ShadowTLSHandshakeOptions>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub strict_mode: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub wildcard_sni: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnellUser {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    pub userkey: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnellInboundOptions {
    #[serde(skip)]
    pub listen: ListenOptions,
    pub version: i32,
    pub psk: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<SnellUser>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub obfs_mode: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mode: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SSHUser {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub user: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub password: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub public_key: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SSHInboundOptions {
    #[serde(skip)]
    pub listen: ListenOptions,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<SSHUser>,
    #[serde(default, skip_serializing_if = "NetworkList::is_empty")]
    pub network: NetworkList,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub host_key: Listable<String>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub host_key_algorithms: Listable<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub server_version: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustTunnelInboundOptions {
    #[serde(skip)]
    pub listen: ListenOptions,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<AuthUser>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub quic_congestion_control: String,
    #[serde(default, skip_serializing_if = "NetworkList::is_empty")]
    pub network: NetworkList,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<InboundTLSOptions>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MieruPortBinding {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub protocol: String,
    #[serde(rename = "portRange", default, skip_serializing_if = "String::is_empty")]
    pub port_range: String,
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub port: u16,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MieruInboundOptions {
    #[serde(skip)]
    pub listen: ListenOptions,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<AuthUser>,
    #[serde(rename = "portBindings", default, skip_serializing_if = "Vec::is_empty")]
    pub port_bindings: Vec<MieruPortBinding>,
    #[serde(default, skip_serializing_if = "NetworkList::is_empty")]
    pub network: NetworkList,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SudokuInboundOptions {
    #[serde(skip)]
    pub listen: ListenOptions,
    pub key: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub aead_method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub padding_min: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub padding_max: Option<i32>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub table_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handshake_timeout: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enable_pure_downlink: Option<bool>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub custom_table: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom_tables: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub disable_http_mask: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub http_mask_mode: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub path_root: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub fallback: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallCookie {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallInboundOptions {
    #[serde(skip)]
    pub dialer: DialerOptions,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub platform: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mode: String,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub read_buffer: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub max_buffered_amount: i32,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub memory_limit: i64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cookies: Vec<CallCookie>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub join_link: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub email: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub password: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BondInboundOptions {
    pub inbounds: Vec<Inbound>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloudflaredInboundOptions {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub token: String,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub ha_connections: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub protocol: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub post_quantum: bool,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub edge_ip_version: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub datagram_version: String,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub grace_period: GoDuration,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub region: String,
    #[serde(default)]
    pub control_dialer: DialerOptions,
    #[serde(default)]
    pub tunnel_dialer: DialerOptions,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TailcatDERPServer {
    pub host: String,
    pub ipv4: String,
    pub ipv6: String,
    pub derp_port: u16,
    pub stun_port: u16,
    pub cert_name: String,
}

impl Serialize for TailcatDERPServer {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if self.ipv4.is_empty()
            && self.ipv6.is_empty()
            && self.derp_port == 0
            && self.stun_port == 0
            && self.cert_name.is_empty()
        {
            serializer.serialize_str(&self.host)
        } else {
            #[derive(Serialize)]
            struct Raw<'a> {
                host: &'a str,
                #[serde(skip_serializing_if = "str::is_empty")]
                ipv4: &'a str,
                #[serde(skip_serializing_if = "str::is_empty")]
                ipv6: &'a str,
                #[serde(skip_serializing_if = "is_zero_u16")]
                derp_port: u16,
                #[serde(skip_serializing_if = "is_zero_u16")]
                stun_port: u16,
                #[serde(skip_serializing_if = "str::is_empty")]
                cert_name: &'a str,
            }
            Raw {
                host: &self.host,
                ipv4: &self.ipv4,
                ipv6: &self.ipv6,
                derp_port: self.derp_port,
                stun_port: self.stun_port,
                cert_name: &self.cert_name,
            }
            .serialize(serializer)
        }
    }
}

impl<'de> Deserialize<'de> for TailcatDERPServer {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            host: String,
            #[serde(default)]
            ipv4: String,
            #[serde(default)]
            ipv6: String,
            #[serde(default)]
            derp_port: u16,
            #[serde(default)]
            stun_port: u16,
            #[serde(default)]
            cert_name: String,
        }
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Repr {
            Host(String),
            Obj(Raw),
        }
        match Repr::deserialize(deserializer)? {
            Repr::Host(host) => Ok(Self {
                host,
                ..Default::default()
            }),
            Repr::Obj(r) => Ok(Self {
                host: r.host,
                ipv4: r.ipv4,
                ipv6: r.ipv6,
                derp_port: r.derp_port,
                stun_port: r.stun_port,
                cert_name: r.cert_name,
            }),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TailcatUser {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    pub public_key: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TailcatInboundOptions {
    #[serde(skip)]
    pub dialer: DialerOptions,
    pub private_key: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pre_shared_key: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<TailcatUser>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub derp_map_url: String,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub derp_region: i32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub derp_servers: Vec<TailcatDERPServer>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_client: Option<Value>,
}

// ============================================================================
// Outbound Options Structs
// ============================================================================

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectOutboundOptions {
    #[serde(skip)]
    pub dialer: DialerOptions,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub override_address: String,
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub override_port: u16,
    #[serde(default, skip_serializing_if = "is_zero_u8")]
    pub proxy_protocol: u8,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StubOutboundOptions {}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BridgeOutboundOptions {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub interface: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub bridge_name: String,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub iproute2_table_index: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub iproute2_rule_index: i32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SOCKSOutboundOptions {
    #[serde(skip)]
    pub dialer: DialerOptions,
    #[serde(skip)]
    pub server: ServerOptions,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub version: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub username: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub password: String,
    #[serde(default, skip_serializing_if = "NetworkList::is_empty")]
    pub network: NetworkList,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_over_tcp: Option<UDPOverTCPOptions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<OutboundTLSOptions>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HTTPOutboundOptions {
    #[serde(skip)]
    pub dialer: DialerOptions,
    #[serde(skip)]
    pub server: ServerOptions,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub username: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub password: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<OutboundTLSOptions>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub path: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: HttpHeaderMap,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub version: i32,
    #[serde(default, skip_serializing_if = "is_false")]
    pub disable_version_fallback: bool,
    #[serde(skip)]
    pub quic: QUICOptions,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowsocksOutboundOptions {
    #[serde(skip)]
    pub dialer: DialerOptions,
    #[serde(skip)]
    pub server: ServerOptions,
    pub method: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub password: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub plugin: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub plugin_opts: String,
    #[serde(default, skip_serializing_if = "NetworkList::is_empty")]
    pub network: NetworkList,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_over_tcp: Option<UDPOverTCPOptions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multiplex: Option<OutboundMultiplexOptions>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowsocksROutboundOptions {
    #[serde(skip)]
    pub dialer: DialerOptions,
    #[serde(skip)]
    pub server: ServerOptions,
    pub method: String,
    pub password: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub obfs: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub obfs_param: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub protocol: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub protocol_param: String,
    #[serde(default, skip_serializing_if = "NetworkList::is_empty")]
    pub network: NetworkList,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VMessOutboundOptions {
    #[serde(skip)]
    pub dialer: DialerOptions,
    #[serde(skip)]
    pub server: ServerOptions,
    pub uuid: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub security: String,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub alter_id: i32,
    #[serde(default, skip_serializing_if = "is_false")]
    pub global_padding: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub authenticated_length: bool,
    #[serde(default, skip_serializing_if = "NetworkList::is_empty")]
    pub network: NetworkList,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<OutboundTLSOptions>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub packet_encoding: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multiplex: Option<OutboundMultiplexOptions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<V2RayTransportOptions>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VLESSOutboundOptions {
    #[serde(skip)]
    pub dialer: DialerOptions,
    #[serde(skip)]
    pub server: ServerOptions,
    pub uuid: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub flow: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub encryption: String,
    #[serde(default, skip_serializing_if = "NetworkList::is_empty")]
    pub network: NetworkList,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<OutboundTLSOptions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multiplex: Option<OutboundMultiplexOptions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<V2RayTransportOptions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub packet_encoding: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrojanOutboundOptions {
    #[serde(skip)]
    pub dialer: DialerOptions,
    #[serde(skip)]
    pub server: ServerOptions,
    pub password: String,
    #[serde(default, skip_serializing_if = "NetworkList::is_empty")]
    pub network: NetworkList,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<OutboundTLSOptions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multiplex: Option<OutboundMultiplexOptions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<V2RayTransportOptions>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NaiveOutboundOptions {
    #[serde(skip)]
    pub dialer: DialerOptions,
    #[serde(skip)]
    pub server: ServerOptions,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub username: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub password: String,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub insecure_concurrency: i32,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra_headers: HttpHeaderMap,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream_receive_window: Option<MemoryBytes>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_over_tcp: Option<UDPOverTCPOptions>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub quic: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub quic_congestion_control: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quic_session_receive_window: Option<MemoryBytes>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<OutboundTLSOptions>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HysteriaOutboundOptions {
    #[serde(skip)]
    pub dialer: DialerOptions,
    #[serde(skip)]
    pub server: ServerOptions,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub server_ports: Listable<String>,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub hop_interval: GoDuration,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub up: Option<MemoryBytes>,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub up_mbps: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub down: Option<MemoryBytes>,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub down_mbps: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub obfs: String,
    #[serde(default, skip_serializing_if = "ReservedBytes::is_empty")]
    pub auth: ReservedBytes,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub auth_str: String,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub recv_window_conn: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub recv_window: u64,
    #[serde(default, skip_serializing_if = "is_false")]
    pub disable_mtu_discovery: bool,
    #[serde(default, skip_serializing_if = "NetworkList::is_empty")]
    pub network: NetworkList,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<OutboundTLSOptions>,
    #[serde(skip)]
    pub quic: QUICOptions,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hysteria2OutboundOptions {
    #[serde(skip)]
    pub dialer: DialerOptions,
    #[serde(skip)]
    pub server: ServerOptions,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub server_ports: Listable<String>,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub hop_interval: GoDuration,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub hop_interval_max: GoDuration,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub up_mbps: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub down_mbps: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub obfs: Option<Hysteria2Obfs>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub password: String,
    #[serde(default, skip_serializing_if = "NetworkList::is_empty")]
    pub network: NetworkList,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<OutboundTLSOptions>,
    #[serde(skip)]
    pub quic: QUICOptions,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub bbr_profile: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub brutal_debug: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub disable_chrome_parrot: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub realm: Option<Value>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TUICOutboundOptions {
    #[serde(skip)]
    pub dialer: DialerOptions,
    #[serde(skip)]
    pub server: ServerOptions,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub uuid: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub password: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub congestion_control: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub udp_relay_mode: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub udp_over_stream: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub zero_rtt_handshake: bool,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub heartbeat: GoDuration,
    #[serde(default, skip_serializing_if = "NetworkList::is_empty")]
    pub network: NetworkList,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<OutboundTLSOptions>,
    #[serde(skip)]
    pub quic: QUICOptions,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JuicityOutboundOptions {
    #[serde(skip)]
    pub dialer: DialerOptions,
    #[serde(skip)]
    pub server: ServerOptions,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub uuid: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub password: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub congestion_control: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pinned_certchain_sha256: String,
    #[serde(default, skip_serializing_if = "NetworkList::is_empty")]
    pub network: NetworkList,
    #[serde(default, skip_serializing_if = "is_false")]
    pub underlay: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<OutboundTLSOptions>,
    #[serde(skip)]
    pub quic: QUICOptions,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowQUICOutboundOptions {
    #[serde(skip)]
    pub dialer: DialerOptions,
    #[serde(skip)]
    pub server: ServerOptions,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub username: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub password: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub server_name: String,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub alpn: Listable<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub congestion_control: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub udp_over_stream: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub zero_rtt_handshake: bool,
    #[serde(default, skip_serializing_if = "NetworkList::is_empty")]
    pub network: NetworkList,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnyTLSOutboundOptions {
    #[serde(skip)]
    pub dialer: DialerOptions,
    #[serde(skip)]
    pub server: ServerOptions,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<OutboundTLSOptions>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub password: String,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub idle_session_check_interval: GoDuration,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub idle_session_timeout: GoDuration,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub min_idle_session: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub client_metadata: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowTLSOutboundOptions {
    #[serde(skip)]
    pub dialer: DialerOptions,
    #[serde(skip)]
    pub server: ServerOptions,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub version: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub password: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<OutboundTLSOptions>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnellOutboundOptions {
    #[serde(skip)]
    pub dialer: DialerOptions,
    #[serde(skip)]
    pub server: ServerOptions,
    pub version: i32,
    pub psk: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub userkey: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub reuse: bool,
    #[serde(default, skip_serializing_if = "NetworkList::is_empty")]
    pub network: NetworkList,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub obfs_mode: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub obfs_host: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mode: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SSHOutboundOptions {
    #[serde(skip)]
    pub dialer: DialerOptions,
    #[serde(skip)]
    pub server: ServerOptions,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub user: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub password: String,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub private_key: Listable<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub private_key_path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub private_key_passphrase: String,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub host_key: Listable<String>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub host_key_algorithms: Listable<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub client_version: String,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub cipher: Listable<String>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub mac: Listable<String>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub kex_algorithm: Listable<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_over_tcp: Option<UDPOverTCPOptions>,
    #[serde(default, skip_serializing_if = "NetworkList::is_empty")]
    pub network: NetworkList,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TorOutboundOptions {
    #[serde(skip)]
    pub dialer: DialerOptions,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub executable_path: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_args: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub data_directory: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub torrc: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustTunnelOutboundOptions {
    #[serde(skip)]
    pub dialer: DialerOptions,
    #[serde(skip)]
    pub server: ServerOptions,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub username: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub password: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub health_check: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub quic: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub quic_congestion_control: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<OutboundTLSOptions>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MieruOutboundOptions {
    #[serde(skip)]
    pub dialer: DialerOptions,
    #[serde(skip)]
    pub server: ServerOptions,
    #[serde(default, skip_serializing_if = "NetworkList::is_empty")]
    pub network: NetworkList,
    #[serde(rename = "portBindings", default, skip_serializing_if = "Vec::is_empty")]
    pub port_bindings: Vec<MieruPortBinding>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub username: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub password: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub multiplexing: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub handshake_mode: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PsiphonOutboundOptions {
    #[serde(skip)]
    pub dialer: DialerOptions,
    #[serde(default, skip_serializing_if = "NetworkList::is_empty")]
    pub network: NetworkList,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub config: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub data_directory: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub egress_region: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub propagation_channel_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sponsor_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub network_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub client_platform: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub client_version: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub remote_server_list_url: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub remote_server_list_download_filename: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub remote_server_list_signature_public_key: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub upstream_proxy_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_default_dns_resolver_with_bind_to_device: Option<bool>,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub establish_tunnel_timeout: GoDuration,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scanner: Option<PsiphonScannerOptions>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsttOptions {
    #[serde(skip)]
    pub dialer: DialerOptions,
    #[serde(rename = "pubkey", default, skip_serializing_if = "String::is_empty")]
    pub public_key: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub domain: String,
    #[serde(rename = "pretest-domain", default, skip_serializing_if = "String::is_empty")]
    pub pretest_domain: String,
    #[serde(rename = "pretest-record-type", default, skip_serializing_if = "String::is_empty")]
    pub pretest_record_type: String,
    #[serde(rename = "record-type", default, skip_serializing_if = "String::is_empty")]
    pub record_type: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub utls: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resolvers: Vec<String>,
    #[serde(rename = "tunnel-per-resolver", default, skip_serializing_if = "is_zero_i32")]
    pub deprecated_tunnel_per_resolver: i32,
    #[serde(rename = "single-resolver", default, skip_serializing_if = "is_false")]
    pub single_resolver: bool,
    #[serde(rename = "dnstt-compat", default, skip_serializing_if = "is_false")]
    pub dnstt_compat: bool,
    #[serde(rename = "clientid-size", default, skip_serializing_if = "Option::is_none")]
    pub client_id_size: Option<i32>,
    #[serde(rename = "max-qname-len", default, skip_serializing_if = "Option::is_none")]
    pub max_qname_len: Option<i32>,
    #[serde(rename = "max-num-labels", default, skip_serializing_if = "Option::is_none")]
    pub max_num_labels: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rps: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<i32>,
    #[serde(rename = "idle-timeout", default, skip_serializing_if = "Option::is_none")]
    pub idle_timeout: Option<GoDuration>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keepalive: Option<GoDuration>,
    #[serde(rename = "open-stream-timeout", default, skip_serializing_if = "Option::is_none")]
    pub open_stream_timeout: Option<GoDuration>,
    #[serde(rename = "max-streams", default, skip_serializing_if = "Option::is_none")]
    pub max_streams: Option<i32>,
    #[serde(rename = "reconnect-min", default, skip_serializing_if = "Option::is_none")]
    pub reconnect_min: Option<GoDuration>,
    #[serde(rename = "reconnect-max", default, skip_serializing_if = "Option::is_none")]
    pub reconnect_max: Option<GoDuration>,
    #[serde(rename = "session-check-interval", default, skip_serializing_if = "Option::is_none")]
    pub session_check_interval: Option<GoDuration>,
    #[serde(rename = "handshake-timeout", default, skip_serializing_if = "Option::is_none")]
    pub handshake_timeout: Option<GoDuration>,
    #[serde(rename = "udp-accept-errors", default, skip_serializing_if = "is_false")]
    pub udp_accept_errors: bool,
    #[serde(rename = "udp-shared-socket", default, skip_serializing_if = "is_false")]
    pub udp_shared_socket: bool,
    #[serde(rename = "udp-timeout", default, skip_serializing_if = "Option::is_none")]
    pub udp_timeout: Option<GoDuration>,
    #[serde(rename = "udp-workers", default, skip_serializing_if = "Option::is_none")]
    pub udp_workers: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smart_pool: Option<SmartPoolOptions>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MasterDNSOptions {
    #[serde(skip)]
    pub dialer: DialerOptions,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub domains: Listable<String>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub resolvers: Listable<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub encryption: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub key: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smart_pool: Option<SmartPoolOptions>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pretest_domain: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pretest_record_type: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub balancing: String,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub packet_duplication: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub setup_packet_duplication: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub upload_compression: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub download_compression: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub base_encode: bool,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub min_upload_mtu: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub max_upload_mtu: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub min_download_mtu: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub max_download_mtu: i32,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub mtu_test_timeout: GoDuration,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub mtu_test_retries: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub mtu_test_parallelism: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_remove_low_mtu_resolvers: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recheck_inactive_resolvers: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_disable_timeout_resolvers: Option<bool>,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub workers: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub process_workers: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub arq_window: i32,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub ready_timeout: GoDuration,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub connect_timeout: GoDuration,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub log_level: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_over_tcp: Option<UDPOverTCPOptions>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SoarOptions {
    #[serde(skip)]
    pub dialer: DialerOptions,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub domain: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub public_key: String,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub resolvers: Listable<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smart_pool: Option<SmartPoolOptions>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pretest_domain: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pretest_record_type: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tcp: String,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub safe_qname: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub max_qname: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub max_answer: i32,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub hold: GoDuration,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub max_inflight: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub max_path_window: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub max_streams: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub stream_window: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub send_buffer: i32,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub session_idle: GoDuration,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub connect_timeout: GoDuration,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GooseRelayOptions {
    #[serde(skip)]
    pub dialer: DialerOptions,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub script_keys: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tunnel_key: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub google_host: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sni: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub debug_timing: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_over_tcp: Option<UDPOverTCPOptions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handshake_timeout: Option<GoDuration>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SudokuHTTPMask {
    #[serde(default, skip_serializing_if = "is_false")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mode: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub host: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub path_root: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub multiplex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<OutboundTLSOptions>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SudokuOutboundOptions {
    #[serde(skip)]
    pub dialer: DialerOptions,
    #[serde(skip)]
    pub server: ServerOptions,
    pub key: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub aead_method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub padding_min: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub padding_max: Option<i32>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub table_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enable_pure_downlink: Option<bool>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub custom_table: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom_tables: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub multiplex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_mask: Option<SudokuHTTPMask>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallOutboundOptions {
    #[serde(skip)]
    pub dialer: DialerOptions,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub platform: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mode: String,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub read_buffer: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub max_buffered_amount: i32,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub memory_limit: i64,
    pub join_link: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cookies: Vec<CallCookie>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BondOutboundMember {
    pub outbound: Outbound,
    #[serde(default)]
    pub download_ratio: u8,
    #[serde(default)]
    pub upload_ratio: u8,
    #[serde(default)]
    pub count: u8,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BondOutboundOptions {
    pub outbounds: Vec<BondOutboundMember>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MASQUEOutboundOptions {
    #[serde(skip)]
    pub dialer: DialerOptions,
    #[serde(default)]
    pub profile: CloudflareProfile,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<MASQUEDeviceOptions>,
    #[serde(default)]
    pub tls: MASQUEOutboundTLSOptions,
    #[serde(default, skip_serializing_if = "is_false")]
    pub use_http2: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub use_ipv6: bool,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub udp_timeout: GoDuration,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub udp_keepalive_period: GoDuration,
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub udp_initial_packet_size: u16,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub mtu: u32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub unique_identifier: String,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub reconnect_delay: GoDuration,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scanner: Option<WARPScannerOptions>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub vhttp: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub server_name: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TailcatOutboundOptions {
    #[serde(skip)]
    pub dialer: DialerOptions,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub private_key: String,
    pub server_public_key: String,
    pub server_disco_key: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pre_shared_key: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub derp_map_url: String,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub derp_region: i32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub derp_servers: Vec<TailcatDERPServer>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_client: Option<Value>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LegacyWireGuardPeer {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub server: String,
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub server_port: u16,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub public_key: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pre_shared_key: String,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub allowed_ips: Listable<IpNet>,
    #[serde(default, skip_serializing_if = "ReservedBytes::is_empty")]
    pub reserved: ReservedBytes,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LegacyWireGuardOutboundOptions {
    #[serde(skip)]
    pub dialer: DialerOptions,
    #[serde(skip)]
    pub server: ServerOptions,
    #[serde(default, skip_serializing_if = "is_false")]
    pub system_interface: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub gso: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub interface_name: String,
    pub local_address: Listable<IpNet>,
    pub private_key: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub peers: Vec<LegacyWireGuardPeer>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub peer_public_key: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pre_shared_key: String,
    #[serde(default, skip_serializing_if = "ReservedBytes::is_empty")]
    pub reserved: ReservedBytes,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub workers: i32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub mtu: u32,
    #[serde(default, skip_serializing_if = "NetworkList::is_empty")]
    pub network: NetworkList,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XrayOutboundOptions {
    #[serde(skip)]
    pub dialer: DialerOptions,
    #[serde(default, skip_serializing_if = "NetworkList::is_empty")]
    pub network: NetworkList,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_over_tcp: Option<UDPOverTCPOptions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xconfig: Option<Map<String, Value>>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub xdebug: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xray_outbound_raw: Option<Map<String, Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xray_fragment: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xray_loglevel: Option<String>,
}

// ============================================================================
// Group Outbound Options
// ============================================================================

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelectorOutboundOptions {
    pub outbounds: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub default: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub interrupt_exist_connections: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct URLTestOutboundOptions {
    pub outbounds: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub url: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub urls: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mode: String,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub interval: GoDuration,
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub tolerance: u16,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub idle_timeout: GoDuration,
    #[serde(default, skip_serializing_if = "is_false")]
    pub interrupt_exist_connections: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BalancerOutboundOptions {
    pub outbounds: Vec<String>,
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub tolerance: u16,
    #[serde(default, skip_serializing_if = "is_zero_f64")]
    pub tolerance_ratio: f64,
    #[serde(default, skip_serializing_if = "is_false")]
    pub interrupt_exist_connections: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub strategy: String,
    #[serde(default, skip_serializing_if = "is_zero_f64")]
    pub delay_acceptable_ratio: f64,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub ttl: GoDuration,
    /// `consistent-hashing` and `sticky-sessions`: buckets to try before a full search; `consistent-hashing`'s 0 is 3.
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub max_retry: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub pool: i32,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub sticky_hash: Listable<String>,
    #[serde(default, skip_serializing_if = "is_zero_f64")]
    pub jitter_weight: f64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FallbackOutboundOptions {
    pub outbounds: Vec<String>,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub blacklist_timeout: GoDuration,
}

// ============================================================================
// Endpoint Options Structs
// ============================================================================

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireGuardPeer {
    #[serde(rename = "name", default, skip_serializing_if = "String::is_empty")]
    pub username: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub address: String,
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub port: u16,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub public_key: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pre_shared_key: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub preshared_key: String,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub allowed_ips: Listable<IpNet>,
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub persistent_keepalive_interval: u16,
    #[serde(default, skip_serializing_if = "ReservedBytes::is_empty")]
    pub reserved: ReservedBytes,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireGuardEndpointOptions {
    #[serde(skip)]
    pub dialer: DialerOptions,
    #[serde(default, skip_serializing_if = "is_false")]
    pub system: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub mtu: u32,
    pub address: Listable<IpNet>,
    pub private_key: String,
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub listen_port: u16,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub peers: Vec<WireGuardPeer>,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub udp_timeout: GoDuration,
    #[serde(default, skip_serializing_if = "UDPNATBehavior::is_default")]
    pub udp_mapping: UDPNATBehavior,
    #[serde(default, skip_serializing_if = "UDPNATBehavior::is_default")]
    pub udp_filtering: UDPNATBehavior,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub udp_nat_max: u32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub workers: i32,
    #[serde(default, skip_serializing_if = "is_false")]
    pub on_demand: bool,
    #[serde(default, skip_serializing_if = "WireGuardNoiseOptions::is_empty")]
    pub noise: WireGuardNoiseOptions,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub awg: Option<AwgOptions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu_discovery: Option<bool>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub fallback_address: Listable<IpAddr>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AwgEndpointOptions {
    #[serde(skip)]
    pub dialer: DialerOptions,
    #[serde(rename = "useIntegratedTun", default, skip_serializing_if = "is_false")]
    pub use_integrated_tun: bool,
    pub private_key: String,
    pub address: Listable<IpNet>,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub mtu: u32,
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub listen_port: u16,
    #[serde(default)]
    pub awg: AwgOptions,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub peers: Vec<WireGuardPeer>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu_discovery: Option<bool>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub fallback_address: Listable<IpAddr>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WARPEndpointOptions {
    #[serde(skip)]
    pub dialer: DialerOptions,
    #[serde(skip)]
    pub server: ServerOptions,
    #[serde(default, skip_serializing_if = "is_false")]
    pub system: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub listen_port: u16,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub udp_timeout: GoDuration,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub workers: i32,
    #[serde(default)]
    pub profile: CloudflareProfile,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub unique_identifier: String,
    #[serde(default, skip_serializing_if = "WireGuardNoiseOptions::is_empty")]
    pub noise: WireGuardNoiseOptions,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub awg: Option<AwgOptions>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub masque: Option<WARPMASQUEOptions>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub private_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface: Option<WARPConfigInterface>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub peers: Vec<WARPConfigPeer>,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub mtu: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scanner: Option<WARPScannerOptions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotate_ports: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu_discovery: Option<bool>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub fallback_address: Listable<IpAddr>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MASQUEClientEndpointOptions {
    #[serde(skip)]
    pub dialer: DialerOptions,
    #[serde(skip)]
    pub server: ServerOptions,
    #[serde(default, skip_serializing_if = "is_false")]
    pub system: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub mtu: u32,
    #[serde(default, skip_serializing_if = "UDPNATBehavior::is_default")]
    pub udp_mapping: UDPNATBehavior,
    #[serde(default, skip_serializing_if = "UDPNATBehavior::is_default")]
    pub udp_filtering: UDPNATBehavior,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub udp_nat_max: u32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub username: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub password: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<OutboundTLSOptions>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub path: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: HttpHeaderMap,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub version: i32,
    #[serde(default, skip_serializing_if = "is_false")]
    pub disable_version_fallback: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub advertise_routes: Vec<IpNet>,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub udp_timeout: GoDuration,
    #[serde(default, skip_serializing_if = "is_false")]
    pub on_demand: bool,
    #[serde(skip)]
    pub quic: QUICOptions,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MASQUEServerEndpointOptions {
    #[serde(skip)]
    pub listen: ListenOptions,
    #[serde(default, skip_serializing_if = "is_false")]
    pub system: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub mtu: u32,
    #[serde(default, skip_serializing_if = "UDPNATBehavior::is_default")]
    pub udp_mapping: UDPNATBehavior,
    #[serde(default, skip_serializing_if = "UDPNATBehavior::is_default")]
    pub udp_filtering: UDPNATBehavior,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub udp_nat_max: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<AuthUser>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub version: Listable<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<InboundTLSOptions>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub path: String,
    pub address: Listable<IpNet>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub advertise_routes: Vec<IpNet>,
    #[serde(skip)]
    pub quic: QUICOptions,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenVPNRemoteOptions {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub server: String,
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub server_port: u16,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub network: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenVPNPullFilterOptions {
    pub action: String,
    pub text: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenVPNControlWrapOptions {
    #[serde(rename = "type", default, skip_serializing_if = "String::is_empty")]
    pub wrap_type: String,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub key: Listable<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub key_path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub direction: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub force_cookie: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenVPNTLSOptions {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub server_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub server_name_type: String,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub certificate: Listable<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub certificate_path: String,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub key: Listable<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub key_path: String,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub client_certificate: Listable<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub client_certificate_path: String,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub client_key: Listable<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub client_key_path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub verify_client_certificate: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub client_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub client_name_type: String,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub peer_fingerprint: Listable<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub crl_path: String,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub remote_certificate_ku: Listable<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub remote_certificate_eku: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub remote_certificate_tls: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub certificate_profile: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ns_certificate_type: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub version_min: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub version_max: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cipher: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub groups: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_wrap: Option<OpenVPNControlWrapOptions>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenVPNClientEndpointOptions {
    #[serde(skip)]
    pub dialer: DialerOptions,
    #[serde(skip)]
    pub server: ServerOptions,
    #[serde(default, skip_serializing_if = "is_false")]
    pub system: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub mtu: u32,
    #[serde(default, skip_serializing_if = "UDPNATBehavior::is_default")]
    pub udp_mapping: UDPNATBehavior,
    #[serde(default, skip_serializing_if = "UDPNATBehavior::is_default")]
    pub udp_filtering: UDPNATBehavior,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub udp_nat_max: u32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mode: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub network: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub servers: Vec<OpenVPNRemoteOptions>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub remote_random: bool,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub address: Listable<IpNet>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_address: Option<IpAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_address_ipv6: Option<IpAddr>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub topology: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub username: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub password: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub auth_retry: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub static_challenge: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub static_challenge_echo: bool,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub static_key: Listable<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub static_key_path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub key_direction: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<OpenVPNTLSOptions>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cipher: String,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub data_ciphers: Listable<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub data_ciphers_fallback: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub auth: String,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub mss_fix: u32,
    #[serde(default, skip_serializing_if = "is_false")]
    pub mss_fix_disabled: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mss_fix_mode: String,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub fragment: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub replay_window: u32,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub replay_window_time: GoDuration,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub compression: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub compression_lzo: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub allow_compression: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub route_no_pull: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pull_filters: Vec<OpenVPNPullFilterOptions>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub routes: Listable<IpNet>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_gateway: Option<IpAddr>,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub route_metric: i32,
    #[serde(default, skip_serializing_if = "is_false")]
    pub redirect_gateway: bool,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub redirect_gateway_flags: Listable<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub redirect_private: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub block_ipv6: bool,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub ping_interval: GoDuration,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub ping_restart: GoDuration,
    #[serde(default, skip_serializing_if = "is_false")]
    pub ping_restart_disabled: bool,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub renegotiate_interval: GoDuration,
    #[serde(default, skip_serializing_if = "is_false")]
    pub renegotiate_disabled: bool,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub renegotiate_bytes: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub renegotiate_packets: u64,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub tls_timeout: GoDuration,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub handshake_window: GoDuration,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub explicit_exit_notify: u32,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub udp_timeout: GoDuration,
    #[serde(default, skip_serializing_if = "is_false")]
    pub on_demand: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenVPNServerEndpointOptions {
    #[serde(skip)]
    pub listen: ListenOptions,
    #[serde(default, skip_serializing_if = "is_false")]
    pub system: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub mtu: u32,
    #[serde(default, skip_serializing_if = "UDPNATBehavior::is_default")]
    pub udp_mapping: UDPNATBehavior,
    #[serde(default, skip_serializing_if = "UDPNATBehavior::is_default")]
    pub udp_filtering: UDPNATBehavior,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub udp_nat_max: u32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mode: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub network: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub remote: String,
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub remote_port: u16,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub max_clients: i32,
    pub address: Listable<IpNet>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_address: Option<IpAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_address_ipv6: Option<IpAddr>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub topology: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub duplicate_cn: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<AuthUser>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub static_key: Listable<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub static_key_path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub key_direction: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<OpenVPNTLSOptions>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cipher: String,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub data_ciphers: Listable<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub data_ciphers_fallback: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub auth: String,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub mss_fix: u32,
    #[serde(default, skip_serializing_if = "is_false")]
    pub mss_fix_disabled: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mss_fix_mode: String,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub replay_window: u32,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub replay_window_time: GoDuration,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub push: Option<Value>,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub ping_interval: GoDuration,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub ping_restart: GoDuration,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub renegotiate_interval: GoDuration,
    #[serde(default, skip_serializing_if = "is_false")]
    pub renegotiate_disabled: bool,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub renegotiate_bytes: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub renegotiate_packets: u64,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub handshake_window: GoDuration,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenConnectTLSOptions {
    #[serde(default, skip_serializing_if = "is_false")]
    pub insecure: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub server_name: String,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub peer_fingerprint: Listable<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub system_trust_disabled: bool,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub certificate_authority: Listable<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub certificate_authority_path: String,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub client_certificate: Listable<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub client_certificate_path: String,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub client_key: Listable<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub client_key_path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub client_key_password: String,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub mca_certificate: Listable<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mca_certificate_path: String,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub mca_key: Listable<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mca_key_path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mca_key_password: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenConnectEndpointOptions {
    #[serde(skip)]
    pub dialer: DialerOptions,
    #[serde(default, skip_serializing_if = "is_false")]
    pub system: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub udp_timeout: GoDuration,
    #[serde(default, skip_serializing_if = "UDPNATBehavior::is_default")]
    pub udp_mapping: UDPNATBehavior,
    #[serde(default, skip_serializing_if = "UDPNATBehavior::is_default")]
    pub udp_filtering: UDPNATBehavior,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub udp_nat_max: u32,
    pub server: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub flavor: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub username: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub password: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub auth_group: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cookie: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<Value>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reported_os: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub user_agent: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub version: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub local_hostname: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mobile: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub csd: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hip: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tncc: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fortinet_host_check: Option<Value>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub no_udp: bool,
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub dtls_local_port: u16,
    #[serde(default, skip_serializing_if = "is_false")]
    pub compression_disabled: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub compression_mode: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub ipv6_disabled: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub http_keepalive_disabled: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub xml_post_disabled: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub external_auth_disabled: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub password_authentication_disabled: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub tcp_keep_alive_enabled: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub pfs: bool,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub mtu: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub base_mtu: u32,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub dpd_interval: GoDuration,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub reconnect_timeout: GoDuration,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub trojan_interval: GoDuration,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub queue_length: u32,
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_insecure_crypto: bool,
    #[serde(default)]
    pub tls: OpenConnectTLSOptions,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub form_entries: Vec<Value>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub on_demand: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TailscaleEndpointOptions {
    #[serde(skip)]
    pub dialer: DialerOptions,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub state_directory: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub auth_key: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub control_url: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub ephemeral: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub hostname: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub accept_routes: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub exit_node: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub exit_node_allow_lan_access: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub advertise_routes: Vec<IpNet>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub advertise_exit_node: bool,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub advertise_tags: Listable<String>,
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub listen_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_server_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relay_server_static_endpoints: Vec<SocketAddr>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub system_interface: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub system_interface_name: String,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub system_interface_mtu: u32,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub udp_timeout: GoDuration,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_server: Option<Value>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub taildrop_directory: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub on_demand: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TunnelUser {
    pub uuid: String,
    pub key: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TunnelClientEndpointOptions {
    pub uuid: String,
    pub key: String,
    pub outbound: Outbound,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TunnelServerEndpointOptions {
    pub uuid: String,
    pub users: Vec<TunnelUser>,
    pub inbound: Inbound,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub connect_timeout: GoDuration,
}

// ============================================================================
// Discriminated Inbound, Outbound, Endpoint, Service, CertificateProvider, HTTPClient
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InboundSpecific {
    Tun(Box<TunInboundOptions>),
    Redirect(Box<RedirectInboundOptions>),
    TProxy(Box<TProxyInboundOptions>),
    Direct(Box<DirectInboundOptions>),
    Socks(Box<SocksInboundOptions>),
    Http(Box<HTTPMixedInboundOptions>),
    Mixed(Box<HTTPMixedInboundOptions>),
    Shadowsocks(Box<ShadowsocksInboundOptions>),
    VMess(Box<VMessInboundOptions>),
    VLESS(Box<VLESSInboundOptions>),
    Trojan(Box<TrojanInboundOptions>),
    Naive(Box<NaiveInboundOptions>),
    Hysteria(Box<HysteriaInboundOptions>),
    Hysteria2(Box<Hysteria2InboundOptions>),
    TUIC(Box<TUICInboundOptions>),
    Juicity(Box<JuicityInboundOptions>),
    ShadowQUIC(Box<ShadowQUICInboundOptions>),
    AnyTLS(Box<AnyTLSInboundOptions>),
    ShadowTLS(Box<ShadowTLSInboundOptions>),
    Snell(Box<SnellInboundOptions>),
    SSH(Box<SSHInboundOptions>),
    TrustTunnel(Box<TrustTunnelInboundOptions>),
    Mieru(Box<MieruInboundOptions>),
    Sudoku(Box<SudokuInboundOptions>),
    Call(Box<CallInboundOptions>),
    Bond(Box<BondInboundOptions>),
    Cloudflared(Box<CloudflaredInboundOptions>),
    Tailcat(Box<TailcatInboundOptions>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inbound {
    pub inbound_type: String,
    pub tag: String,
    pub specific: InboundSpecific,
}

fn serialize_with_listen<T: Serialize>(
    base: &T,
    listen: &ListenOptions,
    quic: Option<&QUICOptions>,
) -> Result<Map<String, Value>, String> {
    let mut m = Map::new();
    merge_into(
        &mut m,
        serde_json::to_value(listen).map_err(|e| e.to_string())?,
    );
    if let Some(q) = quic {
        merge_into(&mut m, serde_json::to_value(q).map_err(|e| e.to_string())?);
    }
    merge_into(
        &mut m,
        serde_json::to_value(base).map_err(|e| e.to_string())?,
    );
    Ok(m)
}

fn serialize_with_dialer<T: Serialize>(
    base: &T,
    dialer: &DialerOptions,
    server: Option<&ServerOptions>,
    quic: Option<&QUICOptions>,
) -> Result<Map<String, Value>, String> {
    let mut m = Map::new();
    merge_into(
        &mut m,
        serde_json::to_value(dialer).map_err(|e| e.to_string())?,
    );
    if let Some(s) = server {
        merge_into(&mut m, serde_json::to_value(s).map_err(|e| e.to_string())?);
    }
    if let Some(q) = quic {
        merge_into(&mut m, serde_json::to_value(q).map_err(|e| e.to_string())?);
    }
    merge_into(
        &mut m,
        serde_json::to_value(base).map_err(|e| e.to_string())?,
    );
    Ok(m)
}

impl Serialize for Inbound {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut m = match &self.specific {
            InboundSpecific::Tun(o) => serde_json::to_value(o)
                .ok()
                .and_then(|v| v.as_object().cloned())
                .unwrap_or_default(),
            InboundSpecific::Redirect(o) => {
                serialize_with_listen(o, &o.listen, None).map_err(serde::ser::Error::custom)?
            }
            InboundSpecific::TProxy(o) => {
                serialize_with_listen(o, &o.listen, None).map_err(serde::ser::Error::custom)?
            }
            InboundSpecific::Direct(o) => {
                serialize_with_listen(o, &o.listen, None).map_err(serde::ser::Error::custom)?
            }
            InboundSpecific::Socks(o) => {
                serialize_with_listen(o, &o.listen, None).map_err(serde::ser::Error::custom)?
            }
            InboundSpecific::Http(o) | InboundSpecific::Mixed(o) => {
                serialize_with_listen(o, &o.listen, Some(&o.quic))
                    .map_err(serde::ser::Error::custom)?
            }
            InboundSpecific::Shadowsocks(o) => {
                serialize_with_listen(o, &o.listen, None).map_err(serde::ser::Error::custom)?
            }
            InboundSpecific::VMess(o) => {
                serialize_with_listen(o, &o.listen, None).map_err(serde::ser::Error::custom)?
            }
            InboundSpecific::VLESS(o) => {
                serialize_with_listen(o, &o.listen, None).map_err(serde::ser::Error::custom)?
            }
            InboundSpecific::Trojan(o) => {
                serialize_with_listen(o, &o.listen, None).map_err(serde::ser::Error::custom)?
            }
            InboundSpecific::Naive(o) => {
                serialize_with_listen(o, &o.listen, None).map_err(serde::ser::Error::custom)?
            }
            InboundSpecific::Hysteria(o) => serialize_with_listen(o, &o.listen, Some(&o.quic))
                .map_err(serde::ser::Error::custom)?,
            InboundSpecific::Hysteria2(o) => serialize_with_listen(o, &o.listen, Some(&o.quic))
                .map_err(serde::ser::Error::custom)?,
            InboundSpecific::TUIC(o) => serialize_with_listen(o, &o.listen, Some(&o.quic))
                .map_err(serde::ser::Error::custom)?,
            InboundSpecific::Juicity(o) => serialize_with_listen(o, &o.listen, Some(&o.quic))
                .map_err(serde::ser::Error::custom)?,
            InboundSpecific::ShadowQUIC(o) => {
                serialize_with_listen(o, &o.listen, None).map_err(serde::ser::Error::custom)?
            }
            InboundSpecific::AnyTLS(o) => {
                serialize_with_listen(o, &o.listen, None).map_err(serde::ser::Error::custom)?
            }
            InboundSpecific::ShadowTLS(o) => {
                serialize_with_listen(o, &o.listen, None).map_err(serde::ser::Error::custom)?
            }
            InboundSpecific::Snell(o) => {
                serialize_with_listen(o, &o.listen, None).map_err(serde::ser::Error::custom)?
            }
            InboundSpecific::SSH(o) => {
                serialize_with_listen(o, &o.listen, None).map_err(serde::ser::Error::custom)?
            }
            InboundSpecific::TrustTunnel(o) => {
                serialize_with_listen(o, &o.listen, None).map_err(serde::ser::Error::custom)?
            }
            InboundSpecific::Mieru(o) => {
                serialize_with_listen(o, &o.listen, None).map_err(serde::ser::Error::custom)?
            }
            InboundSpecific::Sudoku(o) => {
                serialize_with_listen(o, &o.listen, None).map_err(serde::ser::Error::custom)?
            }
            InboundSpecific::Call(o) => serialize_with_dialer(o, &o.dialer, None, None)
                .map_err(serde::ser::Error::custom)?,
            InboundSpecific::Bond(o) => serde_json::to_value(o)
                .ok()
                .and_then(|v| v.as_object().cloned())
                .unwrap_or_default(),
            InboundSpecific::Cloudflared(o) => serde_json::to_value(o)
                .ok()
                .and_then(|v| v.as_object().cloned())
                .unwrap_or_default(),
            InboundSpecific::Tailcat(o) => serialize_with_dialer(o, &o.dialer, None, None)
                .map_err(serde::ser::Error::custom)?,
        };
        m.insert("type".into(), Value::String(self.inbound_type.clone()));
        if !self.tag.is_empty() {
            m.insert("tag".into(), Value::String(self.tag.clone()));
        }
        Value::Object(m).serialize(serializer)
    }
}

fn take_listen_strict(obj: &mut Map<String, Value>) -> Result<ListenOptions, String> {
    let lm = extract_keys(obj, LISTEN_KEYS, &[]);
    let listen: ListenOptions =
        serde_json::from_value(Value::Object(lm)).map_err(|e| e.to_string())?;
    if listen.has_legacy_inbound_fields() {
        return Err(LEGACY_INBOUND_FIELDS_MSG.into());
    }
    Ok(listen)
}

fn take_quic_strict(obj: &mut Map<String, Value>) -> Result<QUICOptions, String> {
    let qm = extract_keys(obj, QUIC_KEYS, &[]);
    serde_json::from_value(Value::Object(qm)).map_err(|e| e.to_string())
}

fn take_dialer_strict(
    obj: &mut Map<String, Value>,
    exclude: &[&str],
) -> Result<DialerOptions, String> {
    let dm = extract_keys(obj, DIALER_KEYS, exclude);
    serde_json::from_value(Value::Object(dm)).map_err(|e| e.to_string())
}

fn take_server_strict(obj: &mut Map<String, Value>) -> Result<ServerOptions, String> {
    let sm = extract_keys(obj, SERVER_KEYS, &[]);
    serde_json::from_value(Value::Object(sm)).map_err(|e| e.to_string())
}

impl<'de> Deserialize<'de> for Inbound {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let mut v = Value::deserialize(deserializer)?;
        let Some(obj) = v.as_object_mut() else {
            return Err(de::Error::custom("inbound must be a JSON object"));
        };
        let inbound_type = obj
            .remove("type")
            .and_then(|val| val.as_str().map(str::to_string))
            .unwrap_or_default();
        let tag = obj
            .remove("tag")
            .and_then(|val| val.as_str().map(str::to_string))
            .unwrap_or_default();

        let specific = parse_inbound_specific(&inbound_type, obj).map_err(de::Error::custom)?;
        Ok(Self {
            inbound_type,
            tag,
            specific,
        })
    }
}

fn parse_inbound_specific(
    inbound_type: &str,
    obj: &mut Map<String, Value>,
) -> Result<InboundSpecific, String> {
    match inbound_type {
        TYPE_TUN => {
            let o: TunInboundOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            Ok(InboundSpecific::Tun(Box::new(o)))
        }
        TYPE_REDIRECT => {
            let listen = take_listen_strict(obj)?;
            let mut o: RedirectInboundOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            o.listen = listen;
            Ok(InboundSpecific::Redirect(Box::new(o)))
        }
        TYPE_TPROXY => {
            let listen = take_listen_strict(obj)?;
            let mut o: TProxyInboundOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            o.listen = listen;
            Ok(InboundSpecific::TProxy(Box::new(o)))
        }
        TYPE_DIRECT => {
            let listen = take_listen_strict(obj)?;
            let mut o: DirectInboundOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            o.listen = listen;
            Ok(InboundSpecific::Direct(Box::new(o)))
        }
        TYPE_SOCKS => {
            let listen = take_listen_strict(obj)?;
            let mut o: SocksInboundOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            o.listen = listen;
            Ok(InboundSpecific::Socks(Box::new(o)))
        }
        TYPE_HTTP => {
            let listen = take_listen_strict(obj)?;
            let quic = take_quic_strict(obj)?;
            let mut o: HTTPMixedInboundOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            o.listen = listen;
            o.quic = quic;
            Ok(InboundSpecific::Http(Box::new(o)))
        }
        TYPE_MIXED => {
            let listen = take_listen_strict(obj)?;
            let mut o: HTTPMixedInboundOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            o.listen = listen;
            Ok(InboundSpecific::Mixed(Box::new(o)))
        }
        TYPE_SHADOWSOCKS => {
            let listen = take_listen_strict(obj)?;
            let mut o: ShadowsocksInboundOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            o.listen = listen;
            Ok(InboundSpecific::Shadowsocks(Box::new(o)))
        }
        TYPE_VMESS => {
            let listen = take_listen_strict(obj)?;
            let mut o: VMessInboundOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            o.listen = listen;
            Ok(InboundSpecific::VMess(Box::new(o)))
        }
        TYPE_VLESS => {
            let listen = take_listen_strict(obj)?;
            let mut o: VLESSInboundOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            o.listen = listen;
            Ok(InboundSpecific::VLESS(Box::new(o)))
        }
        TYPE_TROJAN => {
            let listen = take_listen_strict(obj)?;
            let mut o: TrojanInboundOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            o.listen = listen;
            Ok(InboundSpecific::Trojan(Box::new(o)))
        }
        TYPE_NAIVE => {
            let listen = take_listen_strict(obj)?;
            let mut o: NaiveInboundOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            o.listen = listen;
            Ok(InboundSpecific::Naive(Box::new(o)))
        }
        TYPE_HYSTERIA => {
            let listen = take_listen_strict(obj)?;
            let quic = take_quic_strict(obj)?;
            let mut o: HysteriaInboundOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            o.listen = listen;
            o.quic = quic;
            Ok(InboundSpecific::Hysteria(Box::new(o)))
        }
        TYPE_HYSTERIA2 => {
            let listen = take_listen_strict(obj)?;
            let quic = take_quic_strict(obj)?;
            let mut o: Hysteria2InboundOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            if let Some(ref obfs) = o.obfs {
                obfs.validate()?;
            }
            o.listen = listen;
            o.quic = quic;
            Ok(InboundSpecific::Hysteria2(Box::new(o)))
        }
        TYPE_TUIC => {
            let listen = take_listen_strict(obj)?;
            let quic = take_quic_strict(obj)?;
            let mut o: TUICInboundOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            o.listen = listen;
            o.quic = quic;
            Ok(InboundSpecific::TUIC(Box::new(o)))
        }
        TYPE_JUICITY => {
            let listen = take_listen_strict(obj)?;
            let quic = take_quic_strict(obj)?;
            let mut o: JuicityInboundOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            o.listen = listen;
            o.quic = quic;
            Ok(InboundSpecific::Juicity(Box::new(o)))
        }
        TYPE_SHADOWQUIC => {
            let listen = take_listen_strict(obj)?;
            let mut o: ShadowQUICInboundOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            o.listen = listen;
            Ok(InboundSpecific::ShadowQUIC(Box::new(o)))
        }
        TYPE_ANYTLS => {
            let listen = take_listen_strict(obj)?;
            let mut o: AnyTLSInboundOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            o.listen = listen;
            Ok(InboundSpecific::AnyTLS(Box::new(o)))
        }
        TYPE_SHADOWTLS => {
            let listen = take_listen_strict(obj)?;
            let mut o: ShadowTLSInboundOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            o.listen = listen;
            Ok(InboundSpecific::ShadowTLS(Box::new(o)))
        }
        TYPE_SNELL => {
            let listen = take_listen_strict(obj)?;
            let mut o: SnellInboundOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            if o.version != 5 && o.version != 6 {
                return Err(format!("snell: unsupported version: {}", o.version));
            }
            o.listen = listen;
            Ok(InboundSpecific::Snell(Box::new(o)))
        }
        TYPE_SSH => {
            let listen = take_listen_strict(obj)?;
            let mut o: SSHInboundOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            o.listen = listen;
            Ok(InboundSpecific::SSH(Box::new(o)))
        }
        TYPE_TRUST_TUNNEL => {
            let listen = take_listen_strict(obj)?;
            let mut o: TrustTunnelInboundOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            o.listen = listen;
            Ok(InboundSpecific::TrustTunnel(Box::new(o)))
        }
        TYPE_MIERU => {
            let listen = take_listen_strict(obj)?;
            let mut o: MieruInboundOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            o.listen = listen;
            Ok(InboundSpecific::Mieru(Box::new(o)))
        }
        TYPE_SUDOKU => {
            let listen = take_listen_strict(obj)?;
            let mut o: SudokuInboundOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            o.listen = listen;
            Ok(InboundSpecific::Sudoku(Box::new(o)))
        }
        TYPE_CALL => {
            let dialer = take_dialer_strict(obj, &[])?;
            let mut o: CallInboundOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            o.dialer = dialer;
            Ok(InboundSpecific::Call(Box::new(o)))
        }
        TYPE_BOND => {
            let o: BondInboundOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            Ok(InboundSpecific::Bond(Box::new(o)))
        }
        TYPE_CLOUDFLARED => {
            let o: CloudflaredInboundOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            Ok(InboundSpecific::Cloudflared(Box::new(o)))
        }
        TYPE_TAILCAT => {
            let dialer = take_dialer_strict(obj, &[])?;
            let mut o: TailcatInboundOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            o.dialer = dialer;
            Ok(InboundSpecific::Tailcat(Box::new(o)))
        }
        other => Err(format!("unknown inbound type: {other}")),
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum OutboundSpecific {
    Direct(Box<DirectOutboundOptions>),
    Block(StubOutboundOptions),
    Bridge(Box<BridgeOutboundOptions>),
    SOCKS(Box<SOCKSOutboundOptions>),
    HTTP(Box<HTTPOutboundOptions>),
    Shadowsocks(Box<ShadowsocksOutboundOptions>),
    ShadowsocksR(Box<ShadowsocksROutboundOptions>),
    VMess(Box<VMessOutboundOptions>),
    VLESS(Box<VLESSOutboundOptions>),
    Trojan(Box<TrojanOutboundOptions>),
    Naive(Box<NaiveOutboundOptions>),
    Hysteria(Box<HysteriaOutboundOptions>),
    Hysteria2(Box<Hysteria2OutboundOptions>),
    TUIC(Box<TUICOutboundOptions>),
    Juicity(Box<JuicityOutboundOptions>),
    ShadowQUIC(Box<ShadowQUICOutboundOptions>),
    AnyTLS(Box<AnyTLSOutboundOptions>),
    ShadowTLS(Box<ShadowTLSOutboundOptions>),
    Snell(Box<SnellOutboundOptions>),
    SSH(Box<SSHOutboundOptions>),
    Tor(Box<TorOutboundOptions>),
    TrustTunnel(Box<TrustTunnelOutboundOptions>),
    Mieru(Box<MieruOutboundOptions>),
    Psiphon(Box<PsiphonOutboundOptions>),
    Dnstt(Box<DnsttOptions>),
    MasterDNS(Box<MasterDNSOptions>),
    Soar(Box<SoarOptions>),
    GooseRelay(Box<GooseRelayOptions>),
    Sudoku(Box<SudokuOutboundOptions>),
    Call(Box<CallOutboundOptions>),
    Bond(Box<BondOutboundOptions>),
    MASQUE(Box<MASQUEOutboundOptions>),
    Tailcat(Box<TailcatOutboundOptions>),
    LegacyWireGuard(Box<LegacyWireGuardOutboundOptions>),
    Xray(Box<XrayOutboundOptions>),
    Selector(Box<SelectorOutboundOptions>),
    URLTest(Box<URLTestOutboundOptions>),
    Balancer(Box<BalancerOutboundOptions>),
    Fallback(Box<FallbackOutboundOptions>),
    Custom(Value),
    HInvalid(HInvalidOptions),
    HLazy(Box<HLazyOptions>),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Outbound {
    pub outbound_type: String,
    pub tag: String,
    pub lazy: bool,
    pub specific: OutboundSpecific,
}

impl Outbound {
    ///Migrates legacy `tls.tls_fragment` onto `dialer.tls_fragment` if applicable.
    pub fn migrate_tls_fragment(&mut self) {
        match &mut self.specific {
            OutboundSpecific::HTTP(o) => migrate_tls_fragment(&mut o.dialer, o.tls.as_ref()),
            OutboundSpecific::VMess(o) => migrate_tls_fragment(&mut o.dialer, o.tls.as_ref()),
            OutboundSpecific::VLESS(o) => migrate_tls_fragment(&mut o.dialer, o.tls.as_ref()),
            OutboundSpecific::Trojan(o) => migrate_tls_fragment(&mut o.dialer, o.tls.as_ref()),
            OutboundSpecific::Naive(o) => migrate_tls_fragment(&mut o.dialer, o.tls.as_ref()),
            OutboundSpecific::Hysteria(o) => migrate_tls_fragment(&mut o.dialer, o.tls.as_ref()),
            OutboundSpecific::Hysteria2(o) => migrate_tls_fragment(&mut o.dialer, o.tls.as_ref()),
            OutboundSpecific::TUIC(o) => migrate_tls_fragment(&mut o.dialer, o.tls.as_ref()),
            OutboundSpecific::Juicity(o) => migrate_tls_fragment(&mut o.dialer, o.tls.as_ref()),
            OutboundSpecific::AnyTLS(o) => migrate_tls_fragment(&mut o.dialer, o.tls.as_ref()),
            OutboundSpecific::ShadowTLS(o) => migrate_tls_fragment(&mut o.dialer, o.tls.as_ref()),
            OutboundSpecific::TrustTunnel(o) => migrate_tls_fragment(&mut o.dialer, o.tls.as_ref()),
            _ => {}
        }
    }
}

impl Serialize for Outbound {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if self.outbound_type == TYPE_HINVALID_CONFIG {
            if let OutboundSpecific::HInvalid(ref inv) = self.specific {
                if !inv.raw_config.is_null() {
                    return inv.raw_config.serialize(serializer);
                }
            }
        }
        let mut m = match &self.specific {
            OutboundSpecific::Direct(o) => serialize_with_dialer(o, &o.dialer, None, None)
                .map_err(serde::ser::Error::custom)?,
            OutboundSpecific::Block(_) => Map::new(),
            OutboundSpecific::Bridge(o) => serde_json::to_value(o)
                .ok()
                .and_then(|v| v.as_object().cloned())
                .unwrap_or_default(),
            OutboundSpecific::SOCKS(o) => serialize_with_dialer(o, &o.dialer, Some(&o.server), None)
                .map_err(serde::ser::Error::custom)?,
            OutboundSpecific::HTTP(o) => {
                serialize_with_dialer(o, &o.dialer, Some(&o.server), Some(&o.quic))
                    .map_err(serde::ser::Error::custom)?
            }
            OutboundSpecific::Shadowsocks(o) => {
                serialize_with_dialer(o, &o.dialer, Some(&o.server), None)
                    .map_err(serde::ser::Error::custom)?
            }
            OutboundSpecific::ShadowsocksR(o) => {
                serialize_with_dialer(o, &o.dialer, Some(&o.server), None)
                    .map_err(serde::ser::Error::custom)?
            }
            OutboundSpecific::VMess(o) => {
                serialize_with_dialer(o, &o.dialer, Some(&o.server), None)
                    .map_err(serde::ser::Error::custom)?
            }
            OutboundSpecific::VLESS(o) => {
                serialize_with_dialer(o, &o.dialer, Some(&o.server), None)
                    .map_err(serde::ser::Error::custom)?
            }
            OutboundSpecific::Trojan(o) => {
                serialize_with_dialer(o, &o.dialer, Some(&o.server), None)
                    .map_err(serde::ser::Error::custom)?
            }
            OutboundSpecific::Naive(o) => {
                serialize_with_dialer(o, &o.dialer, Some(&o.server), None)
                    .map_err(serde::ser::Error::custom)?
            }
            OutboundSpecific::Hysteria(o) => {
                serialize_with_dialer(o, &o.dialer, Some(&o.server), Some(&o.quic))
                    .map_err(serde::ser::Error::custom)?
            }
            OutboundSpecific::Hysteria2(o) => {
                serialize_with_dialer(o, &o.dialer, Some(&o.server), Some(&o.quic))
                    .map_err(serde::ser::Error::custom)?
            }
            OutboundSpecific::TUIC(o) => {
                serialize_with_dialer(o, &o.dialer, Some(&o.server), Some(&o.quic))
                    .map_err(serde::ser::Error::custom)?
            }
            OutboundSpecific::Juicity(o) => {
                serialize_with_dialer(o, &o.dialer, Some(&o.server), Some(&o.quic))
                    .map_err(serde::ser::Error::custom)?
            }
            OutboundSpecific::ShadowQUIC(o) => {
                serialize_with_dialer(o, &o.dialer, Some(&o.server), None)
                    .map_err(serde::ser::Error::custom)?
            }
            OutboundSpecific::AnyTLS(o) => {
                serialize_with_dialer(o, &o.dialer, Some(&o.server), None)
                    .map_err(serde::ser::Error::custom)?
            }
            OutboundSpecific::ShadowTLS(o) => {
                serialize_with_dialer(o, &o.dialer, Some(&o.server), None)
                    .map_err(serde::ser::Error::custom)?
            }
            OutboundSpecific::Snell(o) => {
                serialize_with_dialer(o, &o.dialer, Some(&o.server), None)
                    .map_err(serde::ser::Error::custom)?
            }
            OutboundSpecific::SSH(o) => {
                serialize_with_dialer(o, &o.dialer, Some(&o.server), None)
                    .map_err(serde::ser::Error::custom)?
            }
            OutboundSpecific::Tor(o) => serialize_with_dialer(o, &o.dialer, None, None)
                .map_err(serde::ser::Error::custom)?,
            OutboundSpecific::TrustTunnel(o) => {
                serialize_with_dialer(o, &o.dialer, Some(&o.server), None)
                    .map_err(serde::ser::Error::custom)?
            }
            OutboundSpecific::Mieru(o) => {
                serialize_with_dialer(o, &o.dialer, Some(&o.server), None)
                    .map_err(serde::ser::Error::custom)?
            }
            OutboundSpecific::Psiphon(o) => serialize_with_dialer(o, &o.dialer, None, None)
                .map_err(serde::ser::Error::custom)?,
            OutboundSpecific::Dnstt(o) => serialize_with_dialer(o, &o.dialer, None, None)
                .map_err(serde::ser::Error::custom)?,
            OutboundSpecific::MasterDNS(o) => serialize_with_dialer(o, &o.dialer, None, None)
                .map_err(serde::ser::Error::custom)?,
            OutboundSpecific::Soar(o) => serialize_with_dialer(o, &o.dialer, None, None)
                .map_err(serde::ser::Error::custom)?,
            OutboundSpecific::GooseRelay(o) => serialize_with_dialer(o, &o.dialer, None, None)
                .map_err(serde::ser::Error::custom)?,
            OutboundSpecific::Sudoku(o) => {
                serialize_with_dialer(o, &o.dialer, Some(&o.server), None)
                    .map_err(serde::ser::Error::custom)?
            }
            OutboundSpecific::Call(o) => serialize_with_dialer(o, &o.dialer, None, None)
                .map_err(serde::ser::Error::custom)?,
            OutboundSpecific::Bond(o) => serde_json::to_value(o)
                .ok()
                .and_then(|v| v.as_object().cloned())
                .unwrap_or_default(),
            OutboundSpecific::MASQUE(o) => serialize_with_dialer(o, &o.dialer, None, None)
                .map_err(serde::ser::Error::custom)?,
            OutboundSpecific::Tailcat(o) => serialize_with_dialer(o, &o.dialer, None, None)
                .map_err(serde::ser::Error::custom)?,
            OutboundSpecific::LegacyWireGuard(o) => {
                serialize_with_dialer(o, &o.dialer, Some(&o.server), None)
                    .map_err(serde::ser::Error::custom)?
            }
            OutboundSpecific::Xray(o) => serialize_with_dialer(o, &o.dialer, None, None)
                .map_err(serde::ser::Error::custom)?,
            OutboundSpecific::Selector(o) => serde_json::to_value(o)
                .ok()
                .and_then(|v| v.as_object().cloned())
                .unwrap_or_default(),
            OutboundSpecific::URLTest(o) => serde_json::to_value(o)
                .ok()
                .and_then(|v| v.as_object().cloned())
                .unwrap_or_default(),
            OutboundSpecific::Balancer(o) => serde_json::to_value(o)
                .ok()
                .and_then(|v| v.as_object().cloned())
                .unwrap_or_default(),
            OutboundSpecific::Fallback(o) => serde_json::to_value(o)
                .ok()
                .and_then(|v| v.as_object().cloned())
                .unwrap_or_default(),
            OutboundSpecific::Custom(v) => v.as_object().cloned().unwrap_or_default(),
            OutboundSpecific::HInvalid(_) | OutboundSpecific::HLazy(_) => Map::new(),
        };
        m.insert("type".into(), Value::String(self.outbound_type.clone()));
        if !self.tag.is_empty() {
            m.insert("tag".into(), Value::String(self.tag.clone()));
        }
        if self.lazy {
            m.insert("lazy".into(), Value::Bool(true));
        }
        Value::Object(m).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Outbound {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw_config = Value::deserialize(deserializer)?;
        let Some(mut obj) = raw_config.as_object().cloned() else {
            return Err(de::Error::custom("outbound must be a JSON object"));
        };
        let outbound_type = match obj.remove("type") {
            Some(Value::String(s)) => s,
            Some(_) => return Err(de::Error::custom("outbound.type must be a string")),
            None => String::new(),
        };
        let tag = match obj.remove("tag") {
            Some(Value::String(s)) => s,
            Some(_) => return Err(de::Error::custom("outbound.tag must be a string")),
            None => String::new(),
        };
        let lazy = match obj.remove("lazy") {
            Some(Value::Bool(b)) => b,
            Some(_) => return Err(de::Error::custom("outbound.lazy must be a boolean")),
            None => false,
        };

        // H: keep a broken outbound as an invalid placeholder instead of failing the whole config
        match parse_outbound_specific(&outbound_type, &mut obj) {
            Ok(specific) => {
                let mut out = Self {
                    outbound_type,
                    tag,
                    lazy,
                    specific,
                };
                out.migrate_tls_fragment();
                Ok(out)
            }
            Err(err) => Ok(Self {
                outbound_type: TYPE_HINVALID_CONFIG.into(),
                tag,
                lazy,
                specific: OutboundSpecific::HInvalid(HInvalidOptions {
                    raw_config,
                    original_type: outbound_type,
                    err,
                }),
            }),
        }
    }
}

fn parse_outbound_specific(
    outbound_type: &str,
    obj: &mut Map<String, Value>,
) -> Result<OutboundSpecific, String> {
    match outbound_type {
        TYPE_DNS => Err(LEGACY_DNS_OUTBOUND_MSG.into()),
        TYPE_DIRECT => {
            let dialer = take_dialer_strict(obj, &[])?;
            let mut o: DirectOutboundOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            if !o.override_address.is_empty() || o.override_port != 0 {
                return Err(LEGACY_DIRECT_OVERRIDE_MSG.into());
            }
            o.dialer = dialer;
            Ok(OutboundSpecific::Direct(Box::new(o)))
        }
        TYPE_BLOCK => {
            let o: StubOutboundOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            Ok(OutboundSpecific::Block(o))
        }
        TYPE_BRIDGE => {
            let o: BridgeOutboundOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            Ok(OutboundSpecific::Bridge(Box::new(o)))
        }
        TYPE_SOCKS => {
            let dialer = take_dialer_strict(obj, &[])?;
            let server = take_server_strict(obj)?;
            let mut o: SOCKSOutboundOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            o.dialer = dialer;
            o.server = server;
            Ok(OutboundSpecific::SOCKS(Box::new(o)))
        }
        TYPE_HTTP => {
            let dialer = take_dialer_strict(obj, &[])?;
            let server = take_server_strict(obj)?;
            let quic = take_quic_strict(obj)?;
            let mut o: HTTPOutboundOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            o.dialer = dialer;
            o.server = server;
            o.quic = quic;
            Ok(OutboundSpecific::HTTP(Box::new(o)))
        }
        TYPE_SHADOWSOCKS => {
            let dialer = take_dialer_strict(obj, &[])?;
            let server = take_server_strict(obj)?;
            let mut o: ShadowsocksOutboundOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            o.dialer = dialer;
            o.server = server;
            Ok(OutboundSpecific::Shadowsocks(Box::new(o)))
        }
        TYPE_SHADOWSOCKSR => {
            let dialer = take_dialer_strict(obj, &[])?;
            let server = take_server_strict(obj)?;
            let mut o: ShadowsocksROutboundOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            o.dialer = dialer;
            o.server = server;
            Ok(OutboundSpecific::ShadowsocksR(Box::new(o)))
        }
        TYPE_VMESS => {
            let dialer = take_dialer_strict(obj, &[])?;
            let server = take_server_strict(obj)?;
            let mut o: VMessOutboundOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            o.dialer = dialer;
            o.server = server;
            Ok(OutboundSpecific::VMess(Box::new(o)))
        }
        TYPE_VLESS => {
            let dialer = take_dialer_strict(obj, &[])?;
            let server = take_server_strict(obj)?;
            let mut o: VLESSOutboundOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            o.dialer = dialer;
            o.server = server;
            Ok(OutboundSpecific::VLESS(Box::new(o)))
        }
        TYPE_TROJAN => {
            let dialer = take_dialer_strict(obj, &[])?;
            let server = take_server_strict(obj)?;
            let mut o: TrojanOutboundOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            o.dialer = dialer;
            o.server = server;
            Ok(OutboundSpecific::Trojan(Box::new(o)))
        }
        TYPE_NAIVE => {
            let dialer = take_dialer_strict(obj, &[])?;
            let server = take_server_strict(obj)?;
            let mut o: NaiveOutboundOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            o.dialer = dialer;
            o.server = server;
            Ok(OutboundSpecific::Naive(Box::new(o)))
        }
        TYPE_HYSTERIA => {
            let dialer = take_dialer_strict(obj, &[])?;
            let server = take_server_strict(obj)?;
            let quic = take_quic_strict(obj)?;
            let mut o: HysteriaOutboundOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            o.dialer = dialer;
            o.server = server;
            o.quic = quic;
            Ok(OutboundSpecific::Hysteria(Box::new(o)))
        }
        TYPE_HYSTERIA2 => {
            let dialer = take_dialer_strict(obj, &[])?;
            let server = take_server_strict(obj)?;
            let quic = take_quic_strict(obj)?;
            let mut o: Hysteria2OutboundOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            if let Some(ref obfs) = o.obfs {
                obfs.validate()?;
            }
            o.dialer = dialer;
            o.server = server;
            o.quic = quic;
            Ok(OutboundSpecific::Hysteria2(Box::new(o)))
        }
        TYPE_TUIC => {
            let dialer = take_dialer_strict(obj, &[])?;
            let server = take_server_strict(obj)?;
            let quic = take_quic_strict(obj)?;
            let mut o: TUICOutboundOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            o.dialer = dialer;
            o.server = server;
            o.quic = quic;
            Ok(OutboundSpecific::TUIC(Box::new(o)))
        }
        TYPE_JUICITY => {
            let dialer = take_dialer_strict(obj, &[])?;
            let server = take_server_strict(obj)?;
            let quic = take_quic_strict(obj)?;
            let mut o: JuicityOutboundOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            o.dialer = dialer;
            o.server = server;
            o.quic = quic;
            Ok(OutboundSpecific::Juicity(Box::new(o)))
        }
        TYPE_SHADOWQUIC => {
            let dialer = take_dialer_strict(obj, &[])?;
            let server = take_server_strict(obj)?;
            let mut o: ShadowQUICOutboundOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            o.dialer = dialer;
            o.server = server;
            Ok(OutboundSpecific::ShadowQUIC(Box::new(o)))
        }
        TYPE_ANYTLS => {
            let dialer = take_dialer_strict(obj, &[])?;
            let server = take_server_strict(obj)?;
            let mut o: AnyTLSOutboundOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            o.dialer = dialer;
            o.server = server;
            Ok(OutboundSpecific::AnyTLS(Box::new(o)))
        }
        TYPE_SHADOWTLS => {
            let dialer = take_dialer_strict(obj, &[])?;
            let server = take_server_strict(obj)?;
            let mut o: ShadowTLSOutboundOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            o.dialer = dialer;
            o.server = server;
            Ok(OutboundSpecific::ShadowTLS(Box::new(o)))
        }
        TYPE_SNELL => {
            let dialer = take_dialer_strict(obj, &[])?;
            let server = take_server_strict(obj)?;
            let mut o: SnellOutboundOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            if o.version != 4 && o.version != 6 {
                return Err(format!("snell: unsupported version: {}", o.version));
            }
            o.dialer = dialer;
            o.server = server;
            Ok(OutboundSpecific::Snell(Box::new(o)))
        }
        TYPE_SSH => {
            let dialer = take_dialer_strict(obj, &[])?;
            let server = take_server_strict(obj)?;
            let mut o: SSHOutboundOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            o.dialer = dialer;
            o.server = server;
            Ok(OutboundSpecific::SSH(Box::new(o)))
        }
        TYPE_TOR => {
            let dialer = take_dialer_strict(obj, &[])?;
            let mut o: TorOutboundOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            o.dialer = dialer;
            Ok(OutboundSpecific::Tor(Box::new(o)))
        }
        TYPE_TRUST_TUNNEL => {
            let dialer = take_dialer_strict(obj, &[])?;
            let server = take_server_strict(obj)?;
            let mut o: TrustTunnelOutboundOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            o.dialer = dialer;
            o.server = server;
            Ok(OutboundSpecific::TrustTunnel(Box::new(o)))
        }
        TYPE_MIERU => {
            let dialer = take_dialer_strict(obj, &[])?;
            let server = take_server_strict(obj)?;
            let mut o: MieruOutboundOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            o.dialer = dialer;
            o.server = server;
            Ok(OutboundSpecific::Mieru(Box::new(o)))
        }
        TYPE_PSIPHON => {
            let dialer = take_dialer_strict(obj, &[])?;
            let mut o: PsiphonOutboundOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            o.dialer = dialer;
            Ok(OutboundSpecific::Psiphon(Box::new(o)))
        }
        TYPE_DNSTT => {
            let dialer = take_dialer_strict(obj, &[])?;
            let mut o: DnsttOptions = serde_json::from_value(Value::Object(std::mem::take(obj)))
                .map_err(|e| e.to_string())?;
            o.dialer = dialer;
            Ok(OutboundSpecific::Dnstt(Box::new(o)))
        }
        TYPE_MASTER_DNS => {
            let dialer = take_dialer_strict(obj, &["connect_timeout"])?;
            let mut o: MasterDNSOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            o.dialer = dialer;
            Ok(OutboundSpecific::MasterDNS(Box::new(o)))
        }
        TYPE_SOAR => {
            let dialer = take_dialer_strict(obj, &["connect_timeout"])?;
            let mut o: SoarOptions = serde_json::from_value(Value::Object(std::mem::take(obj)))
                .map_err(|e| e.to_string())?;
            o.dialer = dialer;
            Ok(OutboundSpecific::Soar(Box::new(o)))
        }
        TYPE_GOOSE_RELAY => {
            let dialer = take_dialer_strict(obj, &[])?;
            let mut o: GooseRelayOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            o.dialer = dialer;
            Ok(OutboundSpecific::GooseRelay(Box::new(o)))
        }
        TYPE_SUDOKU => {
            let dialer = take_dialer_strict(obj, &[])?;
            let server = take_server_strict(obj)?;
            let mut o: SudokuOutboundOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            o.dialer = dialer;
            o.server = server;
            Ok(OutboundSpecific::Sudoku(Box::new(o)))
        }
        TYPE_CALL => {
            let dialer = take_dialer_strict(obj, &[])?;
            let mut o: CallOutboundOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            o.dialer = dialer;
            Ok(OutboundSpecific::Call(Box::new(o)))
        }
        TYPE_BOND => {
            let o: BondOutboundOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            Ok(OutboundSpecific::Bond(Box::new(o)))
        }
        TYPE_MASQUE => {
            let dialer = take_dialer_strict(obj, &[])?;
            let mut o: MASQUEOutboundOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            o.dialer = dialer;
            Ok(OutboundSpecific::MASQUE(Box::new(o)))
        }
        TYPE_TAILCAT => {
            let dialer = take_dialer_strict(obj, &[])?;
            let mut o: TailcatOutboundOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            o.dialer = dialer;
            Ok(OutboundSpecific::Tailcat(Box::new(o)))
        }
        TYPE_WIREGUARD | TYPE_LEGACY_WIREGUARD => {
            let dialer = take_dialer_strict(obj, &[])?;
            let server = take_server_strict(obj)?;
            let mut o: LegacyWireGuardOutboundOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            o.dialer = dialer;
            o.server = server;
            Ok(OutboundSpecific::LegacyWireGuard(Box::new(o)))
        }
        TYPE_XRAY => {
            let dialer = take_dialer_strict(obj, &[])?;
            let mut o: XrayOutboundOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            o.dialer = dialer;
            Ok(OutboundSpecific::Xray(Box::new(o)))
        }
        TYPE_SELECTOR => {
            let o: SelectorOutboundOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            Ok(OutboundSpecific::Selector(Box::new(o)))
        }
        TYPE_URLTEST => {
            let o: URLTestOutboundOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            Ok(OutboundSpecific::URLTest(Box::new(o)))
        }
        TYPE_BALANCER => {
            let o: BalancerOutboundOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            Ok(OutboundSpecific::Balancer(Box::new(o)))
        }
        TYPE_FALLBACK => {
            let o: FallbackOutboundOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            Ok(OutboundSpecific::Fallback(Box::new(o)))
        }
        TYPE_CUSTOM => Ok(OutboundSpecific::Custom(Value::Object(std::mem::take(obj)))),
        other => Err(format!("unknown outbound type: {other}")),
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum EndpointSpecific {
    WireGuard(Box<WireGuardEndpointOptions>),
    Awg(Box<AwgEndpointOptions>),
    WARP(Box<WARPEndpointOptions>),
    MASQUEClient(Box<MASQUEClientEndpointOptions>),
    MASQUEServer(Box<MASQUEServerEndpointOptions>),
    OpenVPNClient(Box<OpenVPNClientEndpointOptions>),
    OpenVPNServer(Box<OpenVPNServerEndpointOptions>),
    OpenConnect(Box<OpenConnectEndpointOptions>),
    Tailscale(Box<TailscaleEndpointOptions>),
    TunnelClient(Box<TunnelClientEndpointOptions>),
    TunnelServer(Box<TunnelServerEndpointOptions>),
    HInvalid(HInvalidOptions),
    HLazy(Box<HLazyOptions>),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Endpoint {
    pub endpoint_type: String,
    pub tag: String,
    pub lazy: bool,
    pub specific: EndpointSpecific,
}

impl Serialize for Endpoint {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if self.endpoint_type == TYPE_HINVALID_CONFIG {
            if let EndpointSpecific::HInvalid(ref inv) = self.specific {
                if !inv.raw_config.is_null() {
                    return inv.raw_config.serialize(serializer);
                }
            }
        }
        let mut m = match &self.specific {
            EndpointSpecific::WireGuard(o) => serialize_with_dialer(o, &o.dialer, None, None)
                .map_err(serde::ser::Error::custom)?,
            EndpointSpecific::Awg(o) => serialize_with_dialer(o, &o.dialer, None, None)
                .map_err(serde::ser::Error::custom)?,
            EndpointSpecific::WARP(o) => {
                serialize_with_dialer(o, &o.dialer, Some(&o.server), None)
                    .map_err(serde::ser::Error::custom)?
            }
            EndpointSpecific::MASQUEClient(o) => {
                serialize_with_dialer(o, &o.dialer, Some(&o.server), Some(&o.quic))
                    .map_err(serde::ser::Error::custom)?
            }
            EndpointSpecific::MASQUEServer(o) => {
                serialize_with_listen(o, &o.listen, Some(&o.quic))
                    .map_err(serde::ser::Error::custom)?
            }
            EndpointSpecific::OpenVPNClient(o) => {
                serialize_with_dialer(o, &o.dialer, Some(&o.server), None)
                    .map_err(serde::ser::Error::custom)?
            }
            EndpointSpecific::OpenVPNServer(o) => {
                serialize_with_listen(o, &o.listen, None).map_err(serde::ser::Error::custom)?
            }
            EndpointSpecific::OpenConnect(o) => serialize_with_dialer(o, &o.dialer, None, None)
                .map_err(serde::ser::Error::custom)?,
            EndpointSpecific::Tailscale(o) => serialize_with_dialer(o, &o.dialer, None, None)
                .map_err(serde::ser::Error::custom)?,
            EndpointSpecific::TunnelClient(o) => serde_json::to_value(o)
                .ok()
                .and_then(|v| v.as_object().cloned())
                .unwrap_or_default(),
            EndpointSpecific::TunnelServer(o) => serde_json::to_value(o)
                .ok()
                .and_then(|v| v.as_object().cloned())
                .unwrap_or_default(),
            EndpointSpecific::HInvalid(_) | EndpointSpecific::HLazy(_) => Map::new(),
        };
        m.insert("type".into(), Value::String(self.endpoint_type.clone()));
        if !self.tag.is_empty() {
            m.insert("tag".into(), Value::String(self.tag.clone()));
        }
        if self.lazy {
            m.insert("lazy".into(), Value::Bool(true));
        }
        Value::Object(m).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Endpoint {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw_config = Value::deserialize(deserializer)?;
        let Some(mut obj) = raw_config.as_object().cloned() else {
            return Err(de::Error::custom("endpoint must be a JSON object"));
        };
        let endpoint_type = match obj.remove("type") {
            Some(Value::String(s)) => s,
            Some(_) => return Err(de::Error::custom("endpoint.type must be a string")),
            None => String::new(),
        };
        let tag = match obj.remove("tag") {
            Some(Value::String(s)) => s,
            Some(_) => return Err(de::Error::custom("endpoint.tag must be a string")),
            None => String::new(),
        };
        let lazy = match obj.remove("lazy") {
            Some(Value::Bool(b)) => b,
            Some(_) => return Err(de::Error::custom("endpoint.lazy must be a boolean")),
            None => false,
        };

        // H: keep a broken endpoint as an invalid placeholder instead of failing the whole config
        match parse_endpoint_specific(&endpoint_type, &mut obj) {
            Ok(specific) => Ok(Self {
                endpoint_type,
                tag,
                lazy,
                specific,
            }),
            Err(err) => Ok(Self {
                endpoint_type: TYPE_HINVALID_CONFIG.into(),
                tag,
                lazy,
                specific: EndpointSpecific::HInvalid(HInvalidOptions {
                    raw_config,
                    original_type: endpoint_type,
                    err,
                }),
            }),
        }
    }
}

fn parse_endpoint_specific(
    endpoint_type: &str,
    obj: &mut Map<String, Value>,
) -> Result<EndpointSpecific, String> {
    match endpoint_type {
        TYPE_WIREGUARD => {
            let dialer = take_dialer_strict(obj, &[])?;
            let mut o: WireGuardEndpointOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            o.dialer = dialer;
            Ok(EndpointSpecific::WireGuard(Box::new(o)))
        }
        TYPE_AWG => {
            let dialer = take_dialer_strict(obj, &[])?;
            let mut o: AwgEndpointOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            o.dialer = dialer;
            Ok(EndpointSpecific::Awg(Box::new(o)))
        }
        TYPE_WARP => {
            let dialer = take_dialer_strict(obj, &[])?;
            let server = take_server_strict(obj)?;
            let mut o: WARPEndpointOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            o.dialer = dialer;
            o.server = server;
            Ok(EndpointSpecific::WARP(Box::new(o)))
        }
        TYPE_MASQUE_CLIENT => {
            let dialer = take_dialer_strict(obj, &[])?;
            let server = take_server_strict(obj)?;
            let quic = take_quic_strict(obj)?;
            let mut o: MASQUEClientEndpointOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            migrate_tls_fragment(&mut o.dialer, o.tls.as_ref());
            o.dialer = dialer;
            migrate_tls_fragment(&mut o.dialer, o.tls.as_ref());
            o.server = server;
            o.quic = quic;
            Ok(EndpointSpecific::MASQUEClient(Box::new(o)))
        }
        TYPE_MASQUE_SERVER => {
            let listen = take_listen_strict(obj)?;
            let quic = take_quic_strict(obj)?;
            let mut o: MASQUEServerEndpointOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            o.listen = listen;
            o.quic = quic;
            Ok(EndpointSpecific::MASQUEServer(Box::new(o)))
        }
        TYPE_OPENVPN_CLIENT => {
            let dialer = take_dialer_strict(obj, &[])?;
            let server = take_server_strict(obj)?;
            let mut o: OpenVPNClientEndpointOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            o.dialer = dialer;
            o.server = server;
            Ok(EndpointSpecific::OpenVPNClient(Box::new(o)))
        }
        TYPE_OPENVPN_SERVER => {
            let listen = take_listen_strict(obj)?;
            let mut o: OpenVPNServerEndpointOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            o.listen = listen;
            Ok(EndpointSpecific::OpenVPNServer(Box::new(o)))
        }
        TYPE_OPENCONNECT => {
            let dialer = take_dialer_strict(obj, &[])?;
            let mut o: OpenConnectEndpointOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            o.dialer = dialer;
            Ok(EndpointSpecific::OpenConnect(Box::new(o)))
        }
        TYPE_TAILSCALE => {
            let dialer = take_dialer_strict(obj, &[])?;
            let mut o: TailscaleEndpointOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            o.dialer = dialer;
            Ok(EndpointSpecific::Tailscale(Box::new(o)))
        }
        TYPE_TUNNEL_CLIENT => {
            let o: TunnelClientEndpointOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            Ok(EndpointSpecific::TunnelClient(Box::new(o)))
        }
        TYPE_TUNNEL_SERVER => {
            let o: TunnelServerEndpointOptions =
                serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
            Ok(EndpointSpecific::TunnelServer(Box::new(o)))
        }
        other => Err(format!("unknown endpoint type: {other}")),
    }
}

// ============================================================================
// Service, CertificateProvider, HTTPClient, NetworkNamespace
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Service {
    pub service_type: String,
    pub tag: String,
    pub options: Map<String, Value>,
}

impl Serialize for Service {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut m = self.options.clone();
        m.insert("type".into(), Value::String(self.service_type.clone()));
        if !self.tag.is_empty() {
            m.insert("tag".into(), Value::String(self.tag.clone()));
        }
        Value::Object(m).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Service {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let mut v = Value::deserialize(deserializer)?;
        let Some(obj) = v.as_object_mut() else {
            return Err(de::Error::custom("service must be a JSON object"));
        };
        let service_type = obj
            .remove("type")
            .and_then(|val| val.as_str().map(str::to_string))
            .unwrap_or_default();
        let tag = obj
            .remove("tag")
            .and_then(|val| val.as_str().map(str::to_string))
            .unwrap_or_default();
        match service_type.as_str() {
            TYPE_DERP | TYPE_RESOLVED | TYPE_SSM_API | TYPE_API | TYPE_CCM | TYPE_OCM
            | TYPE_OOM_KILLER | TYPE_USBIP_SERVER | TYPE_USBIP_CLIENT | TYPE_HYSTERIA_REALM => {}
            other => return Err(de::Error::custom(format!("unknown service type: {other}"))),
        }
        Ok(Self {
            service_type,
            tag,
            options: std::mem::take(obj),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateProvider {
    pub provider_type: String,
    pub tag: String,
    pub options: Map<String, Value>,
}

impl Serialize for CertificateProvider {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut m = self.options.clone();
        m.insert("type".into(), Value::String(self.provider_type.clone()));
        if !self.tag.is_empty() {
            m.insert("tag".into(), Value::String(self.tag.clone()));
        }
        Value::Object(m).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for CertificateProvider {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let mut v = Value::deserialize(deserializer)?;
        let Some(obj) = v.as_object_mut() else {
            return Err(de::Error::custom(
                "certificate_provider must be a JSON object",
            ));
        };
        let provider_type = obj
            .remove("type")
            .and_then(|val| val.as_str().map(str::to_string))
            .unwrap_or_default();
        let tag = obj
            .remove("tag")
            .and_then(|val| val.as_str().map(str::to_string))
            .unwrap_or_default();
        match provider_type.as_str() {
            TYPE_ACME | TYPE_TAILSCALE | TYPE_CLOUDFLARE_ORIGIN_CA => {}
            other => {
                return Err(de::Error::custom(format!(
                    "unknown certificate provider type: {other}"
                )))
            }
        }
        Ok(Self {
            provider_type,
            tag,
            options: std::mem::take(obj),
        })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HTTPClient {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tag: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub engine: String,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub version: i32,
    #[serde(default, skip_serializing_if = "is_false")]
    pub disable_version_fallback: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: HttpHeaderMap,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<OutboundTLSOptions>,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub idle_timeout: GoDuration,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub keep_alive_period: GoDuration,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream_receive_window: Option<MemoryBytes>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection_receive_window: Option<MemoryBytes>,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub max_concurrent_streams: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub initial_packet_size: i32,
    #[serde(default, skip_serializing_if = "is_false")]
    pub disable_path_mtu_discovery: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detour: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finalmask: Option<FinalMaskOptions>,
    #[serde(default, skip_serializing_if = "TLSFragmentOptions::is_empty")]
    pub tls_fragment: TLSFragmentOptions,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub bind_interface: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inet4_bind_address: Option<IpAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inet6_bind_address: Option<IpAddr>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub bind_address_no_port: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub protect_path: String,
    #[serde(default, skip_serializing_if = "is_zero_fwmark")]
    pub routing_mark: FwMark,
    #[serde(default, skip_serializing_if = "is_false")]
    pub reuse_addr: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub netns: String,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub connect_timeout: GoDuration,
    #[serde(default, skip_serializing_if = "is_false")]
    pub tcp_fast_open: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub tcp_multi_path: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub disable_tcp_keep_alive: bool,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub tcp_keep_alive: GoDuration,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub tcp_keep_alive_interval: GoDuration,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_fragment: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain_resolver: Option<DomainResolveOptions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_strategy: Option<NetworkStrategy>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub network_type: Listable<InterfaceType>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub fallback_network_type: Listable<InterfaceType>,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub fallback_delay: GoDuration,
    #[serde(default, skip_serializing_if = "DomainStrategy::is_default")]
    pub domain_strategy: DomainStrategy,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkNamespace {
    #[serde(rename = "type", default, skip_serializing_if = "String::is_empty")]
    pub ns_type: String,
    pub tag: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pid_file: String,
}
