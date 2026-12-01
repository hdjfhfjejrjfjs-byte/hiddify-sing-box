use std::collections::BTreeMap;
use std::net::IpAddr;

use ipnet::IpNet;
use serde::de::{self, Deserializer};
use serde::ser::Serializer;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::badoption::{
    DomainStrategy, GoDuration, HttpHeaderMap, InterfaceType, Listable, OptimisticDNSOptions,
    Prefixable, is_false, is_zero_u16, is_zero_u32,
};
use crate::constant::{
    DNS_TYPE_DHCP, DNS_TYPE_FAKEIP, DNS_TYPE_GROUP, DNS_TYPE_HOSTS, DNS_TYPE_HTTP3, DNS_TYPE_HTTPS,
    DNS_TYPE_LEGACY, DNS_TYPE_LOCAL, DNS_TYPE_MDNS, DNS_TYPE_MULTI, DNS_TYPE_OPENCONNECT,
    DNS_TYPE_OPENVPN, DNS_TYPE_QUIC, DNS_TYPE_RESOLVED, DNS_TYPE_SDNS, DNS_TYPE_TAILSCALE,
    DNS_TYPE_TCP, DNS_TYPE_TLS, DNS_TYPE_UDP, RULE_ACTION_EVALUATE, RULE_ACTION_PREDEFINED,
    RULE_ACTION_REJECT, RULE_ACTION_RESPOND, RULE_ACTION_ROUTE, RULE_ACTION_ROUTE_OPTIONS,
    RULE_TYPE_DEFAULT, RULE_TYPE_LOGICAL,
};
use crate::protocol::DialerOptions;
use crate::route::RejectActionOptions;
use crate::tls::OutboundTLSOptions;

pub const LEGACY_DNS_FAKEIP_REMOVED_MSG: &str = "legacy DNS fakeip options are deprecated in sing-box 1.12.0 and removed in sing-box 1.14.0, checkout migration: https://sing-box.sagernet.org/migration/#migrate-to-new-dns-server-formats";
pub const LEGACY_DNS_SERVER_REMOVED_MSG: &str = "legacy DNS server formats are deprecated in sing-box 1.12.0 and removed in sing-box 1.14.0, checkout migration: https://sing-box.sagernet.org/migration/#migrate-to-new-dns-server-formats";

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DNSQueryType(pub u16);

impl DNSQueryType {
    pub fn from_name(name: &str) -> Option<Self> {
        let code = match name.trim().to_ascii_uppercase().as_str() {
            "A" => 1,
            "NS" => 2,
            "CNAME" => 5,
            "SOA" => 6,
            "PTR" => 12,
            "MX" => 15,
            "TXT" => 16,
            "AAAA" => 28,
            "SRV" => 33,
            "NAPTR" => 35,
            "OPT" => 41,
            "DS" => 43,
            "RRSIG" => 46,
            "NSEC" => 47,
            "DNSKEY" => 48,
            "TLSA" => 52,
            "SVCB" => 64,
            "HTTPS" => 65,
            "ANY" => 255,
            "CAA" => 257,
            _ => return None,
        };
        Some(Self(code))
    }

    pub fn as_name(self) -> Option<&'static str> {
        match self.0 {
            1 => Some("A"),
            2 => Some("NS"),
            5 => Some("CNAME"),
            6 => Some("SOA"),
            12 => Some("PTR"),
            15 => Some("MX"),
            16 => Some("TXT"),
            28 => Some("AAAA"),
            33 => Some("SRV"),
            35 => Some("NAPTR"),
            41 => Some("OPT"),
            43 => Some("DS"),
            46 => Some("RRSIG"),
            47 => Some("NSEC"),
            48 => Some("DNSKEY"),
            52 => Some("TLSA"),
            64 => Some("SVCB"),
            65 => Some("HTTPS"),
            255 => Some("ANY"),
            257 => Some("CAA"),
            _ => None,
        }
    }
}

impl Serialize for DNSQueryType {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if let Some(name) = self.as_name() {
            serializer.serialize_str(name)
        } else {
            serializer.serialize_u16(self.0)
        }
    }
}

impl<'de> Deserialize<'de> for DNSQueryType {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Repr {
            Code(u16),
            Name(String),
        }
        match Repr::deserialize(deserializer)? {
            Repr::Code(c) => Ok(Self(c)),
            Repr::Name(n) => Self::from_name(&n)
                .or_else(|| n.parse::<u16>().ok().map(Self))
                .ok_or_else(|| de::Error::custom(format!("unknown DNS query type: {n:?}"))),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DNSClientOptions {
    #[serde(default, skip_serializing_if = "DomainStrategy::is_default")]
    pub strategy: DomainStrategy,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub timeout: GoDuration,
    #[serde(default, skip_serializing_if = "is_false")]
    pub disable_cache: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub disable_expire: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub independent_cache: bool,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub cache_capacity: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub optimistic: Option<OptimisticDNSOptions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_subnet: Option<Prefixable>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalDNSServerOptions {
    #[serde(flatten)]
    pub dialer: DialerOptions,
    #[serde(default, skip_serializing_if = "is_false")]
    pub prefer_go: bool,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub neighbor_domain: Listable<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostsDNSServerOptions {
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub path: Listable<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub predefined: BTreeMap<String, Listable<IpAddr>>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteDNSServerOptions {
    #[serde(flatten)]
    pub dialer: DialerOptions,
    #[serde(default)]
    pub server: String,
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub server_port: u16,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteTLSDNSServerOptions {
    #[serde(flatten)]
    pub remote: RemoteDNSServerOptions,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<OutboundTLSOptions>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteHTTPSDNSServerOptions {
    #[serde(flatten)]
    pub remote_tls: RemoteTLSDNSServerOptions,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub method: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: HttpHeaderMap,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupDNSServerOptions {
    #[serde(default)]
    pub servers: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mode: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ignore_ranges: Vec<IpNet>,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub error_ttl: GoDuration,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub win_ttl: GoDuration,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub member_timeout: GoDuration,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultiDNSServerOptions {
    #[serde(flatten)]
    pub dialer: DialerOptions,
    #[serde(default)]
    pub servers: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub parallel: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ignore_ranges: Vec<IpNet>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FakeIPDNSServerOptions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inet4_range: Option<IpNet>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inet6_range: Option<IpNet>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DHCPDNSServerOptions {
    #[serde(flatten)]
    pub local: LocalDNSServerOptions,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub interface: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MDNSDNSServerOptions {
    #[serde(flatten)]
    pub local: LocalDNSServerOptions,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub interface: Listable<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SDNSDNSServerOptions {
    #[serde(flatten)]
    pub dialer: DialerOptions,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub server: String,
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub server_port: u16,
    pub stamp: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointBoundDNSServerOptions {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub endpoint: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub service: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub accept_default_resolvers: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub accept_search_domain: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DNSServerSpecific {
    Local(Box<LocalDNSServerOptions>),
    Hosts(Box<HostsDNSServerOptions>),
    Udp(Box<RemoteDNSServerOptions>),
    Tcp(Box<RemoteDNSServerOptions>),
    Tls(Box<RemoteTLSDNSServerOptions>),
    Quic(Box<RemoteTLSDNSServerOptions>),
    Https(Box<RemoteHTTPSDNSServerOptions>),
    Http3(Box<RemoteHTTPSDNSServerOptions>),
    Group(Box<GroupDNSServerOptions>),
    Multi(Box<MultiDNSServerOptions>),
    FakeIp(Box<FakeIPDNSServerOptions>),
    Dhcp(Box<DHCPDNSServerOptions>),
    Mdns(Box<MDNSDNSServerOptions>),
    Sdns(Box<SDNSDNSServerOptions>),
    EndpointBound(Box<EndpointBoundDNSServerOptions>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DNSServerOptions {
    pub server_type: String,
    pub tag: String,
    pub specific: DNSServerSpecific,
}

impl Serialize for DNSServerOptions {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut val = match &self.specific {
            DNSServerSpecific::Local(o) => serde_json::to_value(o),
            DNSServerSpecific::Hosts(o) => serde_json::to_value(o),
            DNSServerSpecific::Udp(o) | DNSServerSpecific::Tcp(o) => serde_json::to_value(o),
            DNSServerSpecific::Tls(o) | DNSServerSpecific::Quic(o) => serde_json::to_value(o),
            DNSServerSpecific::Https(o) | DNSServerSpecific::Http3(o) => serde_json::to_value(o),
            DNSServerSpecific::Group(o) => serde_json::to_value(o),
            DNSServerSpecific::Multi(o) => serde_json::to_value(o),
            DNSServerSpecific::FakeIp(o) => serde_json::to_value(o),
            DNSServerSpecific::Dhcp(o) => serde_json::to_value(o),
            DNSServerSpecific::Mdns(o) => serde_json::to_value(o),
            DNSServerSpecific::Sdns(o) => serde_json::to_value(o),
            DNSServerSpecific::EndpointBound(o) => serde_json::to_value(o),
        }
        .map_err(serde::ser::Error::custom)?;
        if let Value::Object(ref mut obj) = val {
            obj.insert("type".into(), Value::String(self.server_type.clone()));
            if !self.tag.is_empty() {
                obj.insert("tag".into(), Value::String(self.tag.clone()));
            }
        }
        val.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for DNSServerOptions {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let mut v = Value::deserialize(deserializer)?;
        let Some(obj) = v.as_object_mut() else {
            return Err(de::Error::custom(LEGACY_DNS_SERVER_REMOVED_MSG));
        };
        let server_type = obj
            .remove("type")
            .and_then(|val| val.as_str().map(str::to_string))
            .unwrap_or_default();
        let tag = obj
            .remove("tag")
            .and_then(|val| val.as_str().map(str::to_string))
            .unwrap_or_default();
        if server_type.is_empty() || server_type == DNS_TYPE_LEGACY {
            return Err(de::Error::custom(LEGACY_DNS_SERVER_REMOVED_MSG));
        }
        let rest = Value::Object(std::mem::take(obj));
        let specific = match server_type.as_str() {
            DNS_TYPE_LOCAL => DNSServerSpecific::Local(Box::new(
                serde_json::from_value(rest).map_err(de::Error::custom)?,
            )),
            DNS_TYPE_HOSTS => DNSServerSpecific::Hosts(Box::new(
                serde_json::from_value(rest).map_err(de::Error::custom)?,
            )),
            DNS_TYPE_UDP => DNSServerSpecific::Udp(Box::new(
                serde_json::from_value(rest).map_err(de::Error::custom)?,
            )),
            DNS_TYPE_TCP => DNSServerSpecific::Tcp(Box::new(
                serde_json::from_value(rest).map_err(de::Error::custom)?,
            )),
            DNS_TYPE_TLS => DNSServerSpecific::Tls(Box::new(
                serde_json::from_value(rest).map_err(de::Error::custom)?,
            )),
            DNS_TYPE_QUIC => DNSServerSpecific::Quic(Box::new(
                serde_json::from_value(rest).map_err(de::Error::custom)?,
            )),
            DNS_TYPE_HTTPS => DNSServerSpecific::Https(Box::new(
                serde_json::from_value(rest).map_err(de::Error::custom)?,
            )),
            DNS_TYPE_HTTP3 => DNSServerSpecific::Http3(Box::new(
                serde_json::from_value(rest).map_err(de::Error::custom)?,
            )),
            DNS_TYPE_GROUP => DNSServerSpecific::Group(Box::new(
                serde_json::from_value(rest).map_err(de::Error::custom)?,
            )),
            DNS_TYPE_MULTI => DNSServerSpecific::Multi(Box::new(
                serde_json::from_value(rest).map_err(de::Error::custom)?,
            )),
            DNS_TYPE_FAKEIP => DNSServerSpecific::FakeIp(Box::new(
                serde_json::from_value(rest).map_err(de::Error::custom)?,
            )),
            DNS_TYPE_DHCP => DNSServerSpecific::Dhcp(Box::new(
                serde_json::from_value(rest).map_err(de::Error::custom)?,
            )),
            DNS_TYPE_MDNS => DNSServerSpecific::Mdns(Box::new(
                serde_json::from_value(rest).map_err(de::Error::custom)?,
            )),
            DNS_TYPE_SDNS => DNSServerSpecific::Sdns(Box::new(
                serde_json::from_value(rest).map_err(de::Error::custom)?,
            )),
            DNS_TYPE_TAILSCALE | DNS_TYPE_OPENCONNECT | DNS_TYPE_OPENVPN | DNS_TYPE_RESOLVED => {
                DNSServerSpecific::EndpointBound(Box::new(
                    serde_json::from_value(rest).map_err(de::Error::custom)?,
                ))
            }
            other => {
                return Err(de::Error::custom(format!(
                    "unknown transport type: {other}"
                )))
            }
        };
        Ok(Self {
            server_type,
            tag,
            specific,
        })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DNSRuleMatchResponse {
    pub enabled: bool,
    pub tag: String,
}

impl Serialize for DNSRuleMatchResponse {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if !self.tag.is_empty() {
            serializer.serialize_str(&self.tag)
        } else {
            serializer.serialize_bool(self.enabled)
        }
    }
}

impl<'de> Deserialize<'de> for DNSRuleMatchResponse {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Repr {
            Bool(bool),
            Tag(String),
        }
        match Repr::deserialize(deserializer)? {
            Repr::Bool(enabled) => Ok(Self {
                enabled,
                tag: String::new(),
            }),
            Repr::Tag(tag) => {
                if tag.is_empty() {
                    return Err(de::Error::custom("empty match_response tag"));
                }
                Ok(Self { enabled: true, tag })
            }
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AbstractDNSRouteActionOptions {
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub timeout: GoDuration,
    #[serde(default, skip_serializing_if = "DomainStrategy::is_default")]
    pub strategy: DomainStrategy,
    #[serde(default, skip_serializing_if = "is_false")]
    pub disable_cache: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub disable_optimistic_cache: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rewrite_ttl: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_subnet: Option<Prefixable>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub remove_client_subnet: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub bypass_if_failed: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ipv6_by_outbound: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DNSRouteActionOptions {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub server: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub speculative: bool,
    #[serde(flatten)]
    pub options: AbstractDNSRouteActionOptions,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DNSEvaluateActionOptions {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub server: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tag: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub speculative: bool,
    #[serde(flatten)]
    pub options: AbstractDNSRouteActionOptions,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DNSRouteActionPredefined {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rcode: Option<Value>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub answer: Listable<String>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub ns: Listable<String>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub extra: Listable<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DNSRuleAction {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub action: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub race: bool,
    #[serde(flatten)]
    pub route: DNSRouteActionOptions,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tag: String,
    #[serde(flatten)]
    pub reject: RejectActionOptions,
    #[serde(flatten)]
    pub predefined: DNSRouteActionPredefined,
}

impl DNSRuleAction {
    pub fn effective_action(&self) -> &str {
        if self.action.is_empty() {
            RULE_ACTION_ROUTE
        } else {
            &self.action
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        match self.effective_action() {
            RULE_ACTION_ROUTE
            | RULE_ACTION_EVALUATE
            | RULE_ACTION_RESPOND
            | RULE_ACTION_ROUTE_OPTIONS
            | RULE_ACTION_REJECT
            | RULE_ACTION_PREDEFINED => {}
            other => return Err(format!("unknown DNS rule action: {other}")),
        }
        if self.effective_action() == RULE_ACTION_ROUTE_OPTIONS
            && self.route.options == AbstractDNSRouteActionOptions::default()
        {
            return Err("empty DNS route option action".into());
        }
        self.reject.validate()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawDefaultDNSRule {
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub inbound: Listable<String>,
    #[serde(default, skip_serializing_if = "crate::badoption::is_zero_i32")]
    pub ip_version: i32,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub query_type: Listable<DNSQueryType>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub query_client_subnet: Listable<Prefixable>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub query_dnssec: bool,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub network: Listable<String>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub auth_user: Listable<String>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub protocol: Listable<String>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub domain: Listable<String>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub domain_suffix: Listable<String>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub domain_keyword: Listable<String>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub domain_regex: Listable<String>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub source_ip_cidr: Listable<Prefixable>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub source_ip_is_private: bool,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub source_port: Listable<u16>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub source_port_range: Listable<String>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub port: Listable<u16>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub port_range: Listable<String>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub process_name: Listable<String>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub process_path: Listable<String>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub process_path_regex: Listable<String>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub package_name: Listable<String>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub package_name_regex: Listable<String>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub user: Listable<String>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub user_id: Listable<i32>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub outbound: Listable<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub clash_mode: String,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub network_type: Listable<InterfaceType>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub network_is_expensive: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub network_is_constrained: bool,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub wifi_ssid: Listable<String>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub wifi_bssid: Listable<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub interface_address: BTreeMap<String, Listable<Prefixable>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub network_interface_address: BTreeMap<InterfaceType, Listable<Prefixable>>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub default_interface_address: Listable<Prefixable>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub source_mac_address: Listable<String>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub source_hostname: Listable<String>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub preferred_by: Listable<String>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub rule_set: Listable<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub rule_set_ip_cidr_match_source: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_response: Option<DNSRuleMatchResponse>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub ip_cidr: Listable<Prefixable>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub ip_is_private: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub ip_accept_any: bool,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub tunnel_source: Listable<String>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub tunnel_destination: Listable<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub invert: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DNSRule {
    Default {
        rule: Box<RawDefaultDNSRule>,
        action: Box<DNSRuleAction>,
    },
    Logical {
        mode: String,
        rules: Vec<DNSRule>,
        invert: bool,
        action: Box<DNSRuleAction>,
    },
}

impl Serialize for DNSRule {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Default { rule, action } => {
                let mut v = serde_json::to_value(rule).map_err(serde::ser::Error::custom)?;
                let av = serde_json::to_value(action).map_err(serde::ser::Error::custom)?;
                if let (Value::Object(ref mut m), Value::Object(am)) = (&mut v, av) {
                    for (k, val) in am {
                        m.insert(k, val);
                    }
                }
                v.serialize(serializer)
            }
            Self::Logical {
                mode,
                rules,
                invert,
                action,
            } => {
                let mut m = serde_json::Map::new();
                m.insert("type".into(), Value::String(RULE_TYPE_LOGICAL.into()));
                m.insert("mode".into(), Value::String(mode.clone()));
                m.insert(
                    "rules".into(),
                    serde_json::to_value(rules).map_err(serde::ser::Error::custom)?,
                );
                if *invert {
                    m.insert("invert".into(), Value::Bool(true));
                }
                if let Value::Object(am) =
                    serde_json::to_value(action).map_err(serde::ser::Error::custom)?
                {
                    for (k, val) in am {
                        m.insert(k, val);
                    }
                }
                Value::Object(m).serialize(serializer)
            }
        }
    }
}

impl<'de> Deserialize<'de> for DNSRule {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let mut v = Value::deserialize(deserializer)?;
        let Some(obj) = v.as_object_mut() else {
            return Err(de::Error::custom("DNSRule must be a JSON object"));
        };
        let rtype = obj
            .remove("type")
            .and_then(|val| val.as_str().map(str::to_string))
            .unwrap_or_default();
        match rtype.as_str() {
            "" | RULE_TYPE_DEFAULT => {
                let val = Value::Object(std::mem::take(obj));
                let rule: RawDefaultDNSRule =
                    serde_json::from_value(val.clone()).map_err(de::Error::custom)?;
                let action: DNSRuleAction =
                    serde_json::from_value(val).map_err(de::Error::custom)?;
                action.validate().map_err(de::Error::custom)?;
                Ok(Self::Default {
                    rule: Box::new(rule),
                    action: Box::new(action),
                })
            }
            RULE_TYPE_LOGICAL => {
                let mode = obj
                    .remove("mode")
                    .and_then(|val| val.as_str().map(str::to_string))
                    .unwrap_or_default();
                let rules_val = obj
                    .remove("rules")
                    .unwrap_or_else(|| Value::Array(Vec::new()));
                let invert = obj
                    .remove("invert")
                    .and_then(|val| val.as_bool())
                    .unwrap_or(false);
                let rules: Vec<DNSRule> =
                    serde_json::from_value(rules_val).map_err(de::Error::custom)?;
                let action: DNSRuleAction =
                    serde_json::from_value(Value::Object(std::mem::take(obj)))
                        .map_err(de::Error::custom)?;
                action.validate().map_err(de::Error::custom)?;
                Ok(Self::Logical {
                    mode,
                    rules,
                    invert,
                    action: Box::new(action),
                })
            }
            other => Err(de::Error::custom(format!("unknown rule type: {other}"))),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct DNSOptions {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub servers: Vec<DNSServerOptions>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<DNSRule>,
    #[serde(rename = "final", default, skip_serializing_if = "String::is_empty")]
    pub final_server: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub reverse_mapping: bool,
    #[serde(flatten)]
    pub client: DNSClientOptions,
}

impl<'de> Deserialize<'de> for DNSOptions {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let mut v = Value::deserialize(deserializer)?;
        if let Some(obj) = v.as_object_mut() {
            if obj.contains_key("fakeip") {
                return Err(de::Error::custom(LEGACY_DNS_FAKEIP_REMOVED_MSG));
            }
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            #[serde(default)]
            servers: Vec<DNSServerOptions>,
            #[serde(default)]
            rules: Vec<DNSRule>,
            #[serde(rename = "final", default)]
            final_server: String,
            #[serde(default)]
            reverse_mapping: bool,
            #[serde(default)]
            strategy: DomainStrategy,
            #[serde(default)]
            timeout: GoDuration,
            #[serde(default)]
            disable_cache: bool,
            #[serde(default)]
            disable_expire: bool,
            #[serde(default)]
            independent_cache: bool,
            #[serde(default)]
            cache_capacity: u32,
            #[serde(default)]
            optimistic: Option<OptimisticDNSOptions>,
            #[serde(default)]
            client_subnet: Option<Prefixable>,
        }
        let r: Raw = serde_json::from_value(v).map_err(de::Error::custom)?;
        Ok(Self {
            servers: r.servers,
            rules: r.rules,
            final_server: r.final_server,
            reverse_mapping: r.reverse_mapping,
            client: DNSClientOptions {
                strategy: r.strategy,
                timeout: r.timeout,
                disable_cache: r.disable_cache,
                disable_expire: r.disable_expire,
                independent_cache: r.independent_cache,
                cache_capacity: r.cache_capacity,
                optimistic: r.optimistic,
                client_subnet: r.client_subnet,
            },
        })
    }
}
