#![forbid(unsafe_code)]

pub mod badoption;
pub mod constant;
pub mod dns;
pub mod protocol;
pub mod route;
pub mod security;
pub mod tls;
pub mod transport;

use std::collections::{BTreeMap, HashSet};

use serde::de::{self, Deserializer};
use serde::ser::Serializer;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use crate::badoption::{
    GoDuration, Listable, MemoryBytes, is_false, is_zero_i32, strip_jsonc,
};
use crate::constant::{CERTIFICATE_STORE_SYSTEM, TYPE_HINVALID_CONFIG};
use crate::dns::DNSOptions;
use crate::protocol::{
    CertificateProvider, DialerOptions, Endpoint, EndpointSpecific, HTTPClient, Inbound,
    NetworkNamespace, Outbound, OutboundSpecific, ServerOptions, Service,
};
use crate::route::RouteOptions;

#[derive(Debug, Error)]
pub enum OptionError {
    #[error("JSONC syntax error: {0}")]
    Jsonc(String),
    #[error("JSON parse error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("{0}")]
    Validation(String),
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogOptions {
    #[serde(default, skip_serializing_if = "is_false")]
    pub disabled: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub level: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub output: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub timestamp: bool,
    #[serde(skip)]
    pub disable_color: bool,
}

impl LogOptions {
    /// Returns a normalized copy without `level` for hot-reload comparison: a `LogOptions` that
    /// only sets `level` compares equal to `None`.
    pub fn without_level(opt: Option<&Self>) -> Option<Self> {
        let l = opt?;
        let mut copy = l.clone();
        copy.level.clear();
        copy.disable_color = false;
        if copy == Self::default() {
            None
        } else {
            Some(copy)
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NTPOptions {
    #[serde(default, skip_serializing_if = "is_false")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub interval: GoDuration,
    #[serde(default, skip_serializing_if = "is_false")]
    pub write_to_system: bool,
    #[serde(flatten)]
    pub server: ServerOptions,
    #[serde(flatten)]
    pub dialer: DialerOptions,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateOptions {
    pub store: String,
    pub certificate: Listable<String>,
    pub certificate_path: Listable<String>,
    pub certificate_directory_path: Listable<String>,
}

impl Default for CertificateOptions {
    fn default() -> Self {
        Self {
            store: CERTIFICATE_STORE_SYSTEM.into(),
            certificate: Listable::default(),
            certificate_path: Listable::default(),
            certificate_directory_path: Listable::default(),
        }
    }
}

impl Serialize for CertificateOptions {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Raw<'a> {
            #[serde(skip_serializing_if = "str::is_empty")]
            store: &'a str,
            #[serde(skip_serializing_if = "Listable::is_empty")]
            certificate: &'a Listable<String>,
            #[serde(skip_serializing_if = "Listable::is_empty")]
            certificate_path: &'a Listable<String>,
            #[serde(skip_serializing_if = "Listable::is_empty")]
            certificate_directory_path: &'a Listable<String>,
        }
        let store = if self.store == CERTIFICATE_STORE_SYSTEM {
            ""
        } else {
            self.store.as_str()
        };
        Raw {
            store,
            certificate: &self.certificate,
            certificate_path: &self.certificate_path,
            certificate_directory_path: &self.certificate_directory_path,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for CertificateOptions {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            #[serde(default)]
            store: String,
            #[serde(default)]
            certificate: Listable<String>,
            #[serde(default)]
            certificate_path: Listable<String>,
            #[serde(default)]
            certificate_directory_path: Listable<String>,
        }
        let mut r = Raw::deserialize(deserializer)?;
        if r.store.is_empty() {
            r.store = CERTIFICATE_STORE_SYSTEM.into();
        }
        Ok(Self {
            store: r.store,
            certificate: r.certificate,
            certificate_path: r.certificate_path,
            certificate_directory_path: r.certificate_directory_path,
        })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnifiedDelayOptions {
    #[serde(default, skip_serializing_if = "is_false")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CacheFileOptions {
    #[serde(default, skip_serializing_if = "is_false")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cache_id: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub store_fakeip: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub store_dns: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store_warp_config: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store_masque_config: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub buffer_size: Option<MemoryBytes>,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub flush_interval: GoDuration,
    #[serde(default, skip_serializing_if = "is_false")]
    pub store_rdrc: bool,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub rdrc_timeout: GoDuration,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClashAPIOptions {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub external_controller: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub external_ui: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub external_ui_download_url: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub external_ui_download_detour: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub secret: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub default_mode: String,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub access_control_allow_origin: Listable<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub access_control_allow_private_network: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cache_file: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cache_id: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub store_mode: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub store_selected: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub store_fakeip: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V2RayStatsServiceOptions {
    #[serde(default, skip_serializing_if = "is_false")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inbounds: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub outbounds: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V2RayAPIOptions {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub listen: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stats: Option<V2RayStatsServiceOptions>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HProcsOptions {
    #[serde(default, skip_serializing_if = "is_false")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub min: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub max: i32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DebugOptions {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub listen: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gc_percent: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_stack: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_threads: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub panic_on_fault: Option<bool>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub trace_back: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_limit: Option<MemoryBytes>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oom_killer: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub procs: Option<HProcsOptions>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeepTopOptions {
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub count: i32,
    #[serde(default, skip_serializing_if = "is_false")]
    pub answering: bool,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub countries: Listable<String>,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub batch: i32,
    #[serde(default, skip_serializing_if = "is_false")]
    pub quick: bool,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub pinned: Listable<String>,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub refresh: GoDuration,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MonitoringOptions {
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub interval: GoDuration,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub urls: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ipinfo_url: String,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub workers: i32,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub debounce_window: GoDuration,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub url_test_timeout: GoDuration,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub idle_timeout: GoDuration,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub on_demand_timeouts: Listable<GoDuration>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub ipv6_probe: Listable<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub verify_ipv6: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub ipv6_declared: BTreeMap<String, bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keep_top: Option<KeepTopOptions>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub measure_jitter: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExperimentalOptions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_file: Option<CacheFileOptions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clash_api: Option<ClashAPIOptions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub v2ray_api: Option<V2RayAPIOptions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub debug: Option<DebugOptions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monitoring: Option<MonitoringOptions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unified_delay: Option<UnifiedDelayOptions>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Options {
    #[serde(skip)]
    pub raw_message: Vec<u8>,
    #[serde(rename = "$schema", default, skip_serializing_if = "String::is_empty")]
    pub schema: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log: Option<LogOptions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<DNSOptions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ntp: Option<NTPOptions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate: Option<CertificateOptions>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub certificate_providers: Vec<CertificateProvider>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub http_clients: Vec<HTTPClient>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub network_namespaces: Vec<NetworkNamespace>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub endpoints: Vec<Endpoint>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inbounds: Vec<Inbound>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub outbounds: Vec<Outbound>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route: Option<RouteOptions>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub services: Vec<Service>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub experimental: Option<ExperimentalOptions>,
}

impl<'de> Deserialize<'de> for Options {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            #[serde(rename = "$schema", default)]
            schema: String,
            #[serde(default)]
            log: Option<LogOptions>,
            #[serde(default)]
            dns: Option<DNSOptions>,
            #[serde(default)]
            ntp: Option<NTPOptions>,
            #[serde(default)]
            certificate: Option<CertificateOptions>,
            #[serde(default)]
            certificate_providers: Vec<CertificateProvider>,
            #[serde(default)]
            http_clients: Vec<HTTPClient>,
            #[serde(default)]
            network_namespaces: Vec<NetworkNamespace>,
            #[serde(default)]
            endpoints: Vec<Endpoint>,
            #[serde(default)]
            inbounds: Vec<Inbound>,
            #[serde(default)]
            outbounds: Vec<Outbound>,
            #[serde(default)]
            route: Option<RouteOptions>,
            #[serde(default)]
            services: Vec<Service>,
            #[serde(default)]
            experimental: Option<ExperimentalOptions>,
        }
        let r = Raw::deserialize(deserializer)?;
        let mut opts = Self {
            raw_message: Vec::new(),
            schema: r.schema,
            log: r.log,
            dns: r.dns,
            ntp: r.ntp,
            certificate: r.certificate,
            certificate_providers: r.certificate_providers,
            http_clients: r.http_clients,
            network_namespaces: r.network_namespaces,
            endpoints: r.endpoints,
            inbounds: r.inbounds,
            outbounds: r.outbounds,
            route: r.route,
            services: r.services,
            experimental: r.experimental,
        };
        label_invalid_options(&mut opts);
        check_options(&opts).map_err(de::Error::custom)?;
        Ok(opts)
    }
}

impl Options {
    /// Parses standard JSON or extended JSONC (with `//`, `/* */` comments and trailing commas).
    pub fn from_jsonc_slice(raw: &[u8]) -> Result<Self, OptionError> {
        let stripped = strip_jsonc(raw).map_err(OptionError::Jsonc)?;
        let mut opts: Self = serde_json::from_slice(&stripped)?;
        opts.raw_message = stripped;
        Ok(opts)
    }

    pub fn from_jsonc_str(raw: &str) -> Result<Self, OptionError> {
        Self::from_jsonc_slice(raw.as_bytes())
    }

    pub fn to_json_pretty(&self) -> Result<String, OptionError> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    pub fn to_json_value(&self) -> Result<Value, OptionError> {
        Ok(serde_json::to_value(self)?)
    }
}

/// Prefixes parse errors of `hinvalid` outbounds and endpoints with `"outbounds[i: tag]: ..."` /
/// `"endpoints[i: tag]: ..."` (`option/hinvalid.go`).
pub fn label_invalid_options(options: &mut Options) {
    for (i, outbound) in options.outbounds.iter_mut().enumerate() {
        if outbound.outbound_type == TYPE_HINVALID_CONFIG {
            if let OutboundSpecific::HInvalid(ref mut inv) = outbound.specific {
                if !inv.err.is_empty() {
                    let label = if outbound.tag.is_empty() {
                        i.to_string()
                    } else {
                        outbound.tag.clone()
                    };
                    let prefix = format!("outbounds[{i}: {label}]: ");
                    if !inv.err.starts_with(&prefix) {
                        inv.err = format!("{prefix}{}", inv.err);
                    }
                }
            }
        }
    }
    for (i, endpoint) in options.endpoints.iter_mut().enumerate() {
        if endpoint.endpoint_type == TYPE_HINVALID_CONFIG {
            if let EndpointSpecific::HInvalid(ref mut inv) = endpoint.specific {
                if !inv.err.is_empty() {
                    let label = if endpoint.tag.is_empty() {
                        i.to_string()
                    } else {
                        endpoint.tag.clone()
                    };
                    let prefix = format!("endpoints[{i}: {label}]: ");
                    if !inv.err.starts_with(&prefix) {
                        inv.err = format!("{prefix}{}", inv.err);
                    }
                }
            }
        }
    }
}

pub fn check_options(options: &Options) -> Result<(), String> {
    let mut seen_inbounds = HashSet::new();
    for (i, inbound) in options.inbounds.iter().enumerate() {
        let tag = if inbound.tag.is_empty() {
            i.to_string()
        } else {
            inbound.tag.clone()
        };
        if !seen_inbounds.insert(tag.clone()) {
            return Err(format!("duplicate inbound tag: {tag}"));
        }
    }

    let mut seen_outbounds = HashSet::new();
    for (i, outbound) in options.outbounds.iter().enumerate() {
        let tag = if outbound.tag.is_empty() {
            i.to_string()
        } else {
            outbound.tag.clone()
        };
        if !seen_outbounds.insert(tag.clone()) {
            return Err(format!("duplicate outbound/endpoint tag: {tag}"));
        }
    }
    for (i, endpoint) in options.endpoints.iter().enumerate() {
        let tag = if endpoint.tag.is_empty() {
            i.to_string()
        } else {
            endpoint.tag.clone()
        };
        if !seen_outbounds.insert(tag.clone()) {
            return Err(format!("duplicate outbound/endpoint tag: {tag}"));
        }
    }

    let mut seen_providers = HashSet::new();
    for (i, provider) in options.certificate_providers.iter().enumerate() {
        let tag = if provider.tag.is_empty() {
            i.to_string()
        } else {
            provider.tag.clone()
        };
        if !seen_providers.insert(tag.clone()) {
            return Err(format!("duplicate certificate provider tag: {tag}"));
        }
    }

    let mut seen_clients = HashSet::new();
    for client in &options.http_clients {
        if client.tag.is_empty() {
            return Err("missing http client tag".into());
        }
        if !seen_clients.insert(client.tag.as_str()) {
            return Err(format!("duplicate http client tag: {}", client.tag));
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::badoption::{ResolverDiscoveryOptions, SmartPoolOptions};
    use crate::constant::{
        INSECURE_NO_CIPHER, INSECURE_PLAINTEXT, INSECURE_TLS_UNVERIFIED, INSECURE_WEAK_CIPHER,
        TYPE_HINVALID_CONFIG, TYPE_SOCKS, TYPE_VLESS,
    };
    use crate::dns::{DNSRule, DNSRuleAction, MultiDNSServerOptions, SDNSDNSServerOptions};
    use crate::protocol::{
        AwgEndpointOptions, AwgOptions, BalancerOutboundOptions, DnsttOptions, HLazyOptions,
        Hysteria2OutboundOptions, MASQUEOutboundOptions, MASQUEOutboundTLSOptions,
        MasterDNSOptions, ShadowsocksOutboundOptions, ShadowsocksROutboundOptions, SoarOptions,
        TrojanOutboundOptions, URLTestOutboundOptions, VLESSOutboundOptions, VMessOutboundOptions,
        XrayOutboundOptions,
    };
    use crate::route::{HeadlessRule, Rule, RuleAction, RuleSet};
    use crate::security::{endpoint_specific_insecure_reason, outbound_specific_insecure_reason};
    use crate::tls::{OutboundRealityOptions, OutboundTLSOptions, TLSFragmentOptions};
    use crate::transport::V2RayXHTTPOptions;

    #[test]
    fn test_h_jsonc_and_hinvalid_do_not_fail_decode() {
        let raw = r#"{
            // JSONC line comment
            "endpoints": [
                {"type": "no-such-endpoint", "tag": "bad-endpoint",},
            ],
            /* block comment */
            "outbounds": [
                {"type": "socks", "tag": "good", "server": "127.0.0.1", "server_port": 1080},
                {"type": "vless", "tag": "bad-vless", "server": "127.0.0.1", "server_port": 443, "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811", "unknown_field": 1},
                {"type": "no-such-type", "server": "127.0.0.1"},
            ],
        }"#;

        let options = Options::from_jsonc_str(raw).expect("JSONC with invalid outbound must parse");
        assert_eq!(options.outbounds[0].outbound_type, TYPE_SOCKS);

        let bad = &options.outbounds[1];
        assert_eq!(bad.outbound_type, TYPE_HINVALID_CONFIG);
        assert_eq!(bad.tag, "bad-vless");
        let OutboundSpecific::HInvalid(ref inv) = bad.specific else {
            panic!("expected HInvalid");
        };
        assert_eq!(inv.original_type, TYPE_VLESS);
        assert!(inv.err.contains("outbounds[1: bad-vless]: "));
        assert!(inv.err.contains("unknown_field"));

        let OutboundSpecific::HInvalid(ref untagged) = options.outbounds[2].specific else {
            panic!("expected HInvalid");
        };
        assert!(untagged
            .err
            .contains("outbounds[2: 2]: unknown outbound type: no-such-type"));

        let ep = &options.endpoints[0];
        assert_eq!(ep.endpoint_type, TYPE_HINVALID_CONFIG);
        let EndpointSpecific::HInvalid(ref ep_inv) = ep.specific else {
            panic!("expected HInvalid endpoint");
        };
        assert!(ep_inv
            .err
            .contains("endpoints[0: bad-endpoint]: unknown endpoint type"));

        // Re-marshalling keeps the original raw config of invalid entries
        let remarshalled = serde_json::to_string(bad).unwrap();
        assert!(remarshalled.contains(r#""unknown_field":1"#));
        assert!(remarshalled.contains(r#""type":"vless""#));
    }

    #[test]
    fn test_h_migrate_tls_fragment_on_outbound_decode() {
        let raw = r#"{
            "outbounds": [
                {
                    "type": "vless",
                    "tag": "v1",
                    "server": "example.com",
                    "server_port": 443,
                    "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811",
                    "tls": {
                        "enabled": true,
                        "tls_fragment": { "enabled": true, "size": "10-20", "sleep": "1-2" }
                    }
                },
                {
                    "type": "vless",
                    "tag": "v2",
                    "server": "example.com",
                    "server_port": 443,
                    "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811",
                    "tls_fragment": { "enabled": true, "size": "1-2" },
                    "tls": {
                        "enabled": true,
                        "tls_fragment": { "enabled": true, "size": "10-20", "sleep": "1-2" }
                    }
                }
            ]
        }"#;
        let opts = Options::from_jsonc_str(raw).unwrap();
        let OutboundSpecific::VLESS(ref v1) = opts.outbounds[0].specific else {
            panic!("expected VLESS");
        };
        assert_eq!(
            v1.dialer.tls_fragment,
            TLSFragmentOptions {
                enabled: true,
                size: "10-20".into(),
                sleep: "1-2".into(),
                ..Default::default()
            }
        );
        let OutboundSpecific::VLESS(ref v2) = opts.outbounds[1].specific else {
            panic!("expected VLESS");
        };
        assert_eq!(v2.dialer.tls_fragment.size, "1-2");
    }

    #[test]
    fn test_h_v2ray_xhttp_validation_and_normalization() {
        let xhttp: V2RayXHTTPOptions = serde_json::from_str(r#"{"path": "sub?foo=bar"}"#).unwrap();
        assert_eq!(xhttp.mode, "auto");
        assert_eq!(xhttp.base.normalized_path(), "/sub/");
        assert_eq!(xhttp.base.normalized_query(), "foo=bar");
        assert_eq!(xhttp.base.x_padding_bytes.from, 100);
        assert_eq!(xhttp.base.x_padding_bytes.to, 1000);
        assert_eq!(xhttp.base.x_padding_placement, "queryInHeader");
        assert_eq!(xhttp.base.x_padding_method, "repeat-x");
        assert!(xhttp.base.xmux.is_some());

        // Host header is forbidden
        let bad_host = serde_json::from_str::<V2RayXHTTPOptions>(
            r#"{"headers": {"Host": "evil.example.com"}}"#,
        );
        assert!(bad_host.is_err());

        // GET uplink only allowed in packet-up mode
        let bad_get =
            serde_json::from_str::<V2RayXHTTPOptions>(r#"{"mode": "stream-up", "uplink_http_method": "GET"}"#);
        assert!(bad_get.is_err());
        let ok_get =
            serde_json::from_str::<V2RayXHTTPOptions>(r#"{"mode": "packet-up", "uplink_http_method": "get"}"#)
                .unwrap();
        assert_eq!(ok_get.base.uplink_http_method, "GET");
    }

    #[test]
    fn test_h_rules_dns_and_ruleset_validation() {
        let rule: Rule = serde_json::from_str(
            r#"{"tunnel_source":"a","tunnel_destination":["b","c"],"outbound":"direct"}"#,
        )
        .unwrap();
        let encoded = serde_json::to_string(&rule).unwrap();
        let decoded: Rule = serde_json::from_str(&encoded).unwrap();
        assert_eq!(rule, decoded);

        let action: RuleAction = serde_json::from_str(
            r#"{"action":"route-options","override_tunnel_destination":"uuid-c"}"#,
        )
        .unwrap();
        assert_eq!(action.route.options.override_tunnel_destination, "uuid-c");

        // Nested rule with action must fail
        let bad_nested = serde_json::from_str::<Rule>(
            r#"{"type":"logical","mode":"and","rules":[{"domain":"example.com","outbound":"direct"}],"outbound":"direct"}"#,
        );
        assert!(bad_nested.is_err());

        let dns_action: DNSRuleAction =
            serde_json::from_str(r#"{"action":"route","server":"remote","bypass_if_failed":true}"#)
                .unwrap();
        assert!(dns_action.route.options.bypass_if_failed);

        let dns_rule: DNSRule =
            serde_json::from_str(r#"{"tunnel_source":["a"],"server":"local"}"#).unwrap();
        let _ = serde_json::to_string(&dns_rule).unwrap();

        let headless: HeadlessRule = serde_json::from_str(r#"{"tunnel_destination":"x"}"#).unwrap();
        let _ = serde_json::to_string(&headless).unwrap();

        // RuleSet format inference & multi-tag {tag} check
        let rs: RuleSet = serde_json::from_str(
            r#"{"type":"remote","tag":["ads","trackers"],"url":"https://example.com/{tag}.srs"}"#,
        )
        .unwrap();
        assert_eq!(rs.format, "binary");
        let bad_rs = serde_json::from_str::<RuleSet>(
            r#"{"type":"remote","tag":["ads","trackers"],"url":"https://example.com/fixed.srs"}"#,
        );
        assert!(bad_rs.is_err());
    }

    #[test]
    fn test_h_hiddify_protocol_and_dns_options() {
        let exp: ExperimentalOptions = serde_json::from_str(
            r#"{
                "cache_file":{"enabled":true,"store_warp_config":false,"store_masque_config":true},
                "unified_delay":{"enabled":true},
                "monitoring":{"interval":"30s","urls":["https://a.example/generate_204"],"workers":3,"url_test_timeout":"5s"}
            }"#,
        )
        .unwrap();
        assert_eq!(
            exp.cache_file.as_ref().unwrap().store_warp_config,
            Some(false)
        );
        assert!(exp.unified_delay.as_ref().unwrap().enabled);
        assert_eq!(exp.monitoring.as_ref().unwrap().workers, 3);

        let dnstt: DnsttOptions = serde_json::from_str(
            r#"{"pubkey":"pk","domain":"t.example","resolvers":["auto","8.8.8.8"],"max-qname-len":101,"idle-timeout":"10s","smart_pool":true}"#,
        )
        .unwrap();
        assert_eq!(dnstt.public_key, "pk");
        assert_eq!(dnstt.max_qname_len, Some(101));
        assert!(dnstt.smart_pool.as_ref().unwrap().is_enabled());

        let soar: SoarOptions = serde_json::from_str(
            r#"{"domain":"t.example.com","smart_pool":{"enabled":false,"discovery":{"country":"cn","sample_ranges":8}}}"#,
        )
        .unwrap();
        assert!(!SmartPoolOptions::is_enabled_or(soar.smart_pool.as_ref(), true));
        assert_eq!(
            SmartPoolOptions::discovery_options(soar.smart_pool.as_ref()),
            ResolverDiscoveryOptions {
                country: "cn".into(),
                sample_ranges: 8,
                ..Default::default()
            }
        );

        let _sdns: SDNSDNSServerOptions = serde_json::from_str(
            r#"{"server":"1.1.1.1","stamp":"sdns://AgcAAAAAAAAABzEuMC4wLjEAEmRucy5jbG91ZGZsYXJlLmNvbQovZG5zLXF1ZXJ5"}"#,
        )
        .unwrap();
        let multi: MultiDNSServerOptions = serde_json::from_str(
            r#"{"servers":["a","b"],"parallel":true,"ignore_ranges":["10.0.0.0/8"]}"#,
        )
        .unwrap();
        assert!(multi.parallel);

        let awg = AwgOptions {
            jc: 3,
            h1: "11".into(),
            h2: "22".into(),
            h3: "33".into(),
            h4: "44".into(),
            ..Default::default()
        };
        assert!(awg.is_available());
        assert_eq!(awg.reserved_message_types().unwrap(), [11, 22, 33, 44]);

        let _ep: AwgEndpointOptions = serde_json::from_str(
            r#"{"private_key":"k","address":["10.0.0.2/32"],"awg":{"jc":3,"s1":10,"h1":"1"},"peers":[{"address":"1.2.3.4","port":51820,"public_key":"p","allowed_ips":["0.0.0.0/0"]}]}"#,
        )
        .unwrap();

        let _urltest: URLTestOutboundOptions = serde_json::from_str(
            r#"{"outbounds":["a","b"],"urls":["https://x.example","https://y.example"]}"#,
        )
        .unwrap();
        let _bal: BalancerOutboundOptions = serde_json::from_str(
            r#"{"outbounds":["a"],"strategy":"lowest-delay","delay_acceptable_ratio":1.5,"ttl":"1m"}"#,
        )
        .unwrap();
    }

    #[test]
    fn test_h_insecure_reason() {
        let verified = Some(OutboundTLSOptions {
            enabled: true,
            server_name: "example.com".into(),
            ..Default::default()
        });
        let unverified = Some(OutboundTLSOptions {
            enabled: true,
            insecure: true,
            ..Default::default()
        });
        let pinned = Some(OutboundTLSOptions {
            enabled: true,
            insecure: true,
            certificate_public_key_sha256: vec!["ab".to_string()].into(),
            ..Default::default()
        });
        let reality = Some(OutboundTLSOptions {
            enabled: true,
            insecure: true,
            reality: Some(OutboundRealityOptions {
                enabled: true,
                public_key: "k".into(),
                ..Default::default()
            }),
            ..Default::default()
        });

        assert_eq!(
            outbound_specific_insecure_reason(&OutboundSpecific::SOCKS(Box::default())),
            INSECURE_PLAINTEXT
        );
        assert_eq!(
            outbound_specific_insecure_reason(&OutboundSpecific::VLESS(Box::new(
                VLESSOutboundOptions {
                    tls: verified.clone(),
                    ..Default::default()
                }
            ))),
            ""
        );
        assert_eq!(
            outbound_specific_insecure_reason(&OutboundSpecific::VLESS(Box::new(
                VLESSOutboundOptions {
                    tls: unverified.clone(),
                    ..Default::default()
                }
            ))),
            INSECURE_TLS_UNVERIFIED
        );
        assert_eq!(
            outbound_specific_insecure_reason(&OutboundSpecific::VLESS(Box::new(
                VLESSOutboundOptions {
                    tls: pinned.clone(),
                    ..Default::default()
                }
            ))),
            ""
        );
        assert_eq!(
            outbound_specific_insecure_reason(&OutboundSpecific::VLESS(Box::new(
                VLESSOutboundOptions {
                    tls: reality,
                    ..Default::default()
                }
            ))),
            ""
        );
        assert_eq!(
            outbound_specific_insecure_reason(&OutboundSpecific::VLESS(Box::new(
                VLESSOutboundOptions {
                    encryption: "mlkem768x25519plus.native.0rtt.x".into(),
                    ..Default::default()
                }
            ))),
            ""
        );
        assert_eq!(
            outbound_specific_insecure_reason(&OutboundSpecific::Trojan(Box::new(
                TrojanOutboundOptions {
                    tls: unverified.clone(),
                    ..Default::default()
                }
            ))),
            INSECURE_TLS_UNVERIFIED
        );
        assert_eq!(
            outbound_specific_insecure_reason(&OutboundSpecific::VMess(Box::new(
                VMessOutboundOptions {
                    security: "aes-128-gcm".into(),
                    tls: unverified.clone(),
                    ..Default::default()
                }
            ))),
            ""
        );
        assert_eq!(
            outbound_specific_insecure_reason(&OutboundSpecific::VMess(Box::new(
                VMessOutboundOptions {
                    security: "none".into(),
                    ..Default::default()
                }
            ))),
            INSECURE_NO_CIPHER
        );
        assert_eq!(
            outbound_specific_insecure_reason(&OutboundSpecific::Shadowsocks(Box::new(
                ShadowsocksOutboundOptions {
                    method: "none".into(),
                    ..Default::default()
                }
            ))),
            INSECURE_NO_CIPHER
        );
        assert_eq!(
            outbound_specific_insecure_reason(&OutboundSpecific::ShadowsocksR(Box::new(
                ShadowsocksROutboundOptions {
                    method: "table".into(),
                    ..Default::default()
                }
            ))),
            INSECURE_WEAK_CIPHER
        );
        assert_eq!(
            outbound_specific_insecure_reason(&OutboundSpecific::Hysteria2(Box::new(
                Hysteria2OutboundOptions {
                    tls: pinned,
                    ..Default::default()
                }
            ))),
            ""
        );
        assert_eq!(
            outbound_specific_insecure_reason(&OutboundSpecific::MasterDNS(Box::default())),
            INSECURE_WEAK_CIPHER
        );
        assert_eq!(
            outbound_specific_insecure_reason(&OutboundSpecific::MasterDNS(Box::new(
                MasterDNSOptions {
                    encryption: "aes-256-gcm".into(),
                    ..Default::default()
                }
            ))),
            ""
        );
        assert_eq!(
            outbound_specific_insecure_reason(&OutboundSpecific::MASQUE(Box::new(
                MASQUEOutboundOptions {
                    tls: MASQUEOutboundTLSOptions {
                        insecure: true,
                        ..Default::default()
                    },
                    ..Default::default()
                }
            ))),
            INSECURE_TLS_UNVERIFIED
        );
        assert_eq!(
            endpoint_specific_insecure_reason(&EndpointSpecific::WARP(Box::default())),
            ""
        );
        assert_eq!(
            outbound_specific_insecure_reason(&OutboundSpecific::Selector(Box::default())),
            ""
        );
        assert_eq!(
            outbound_specific_insecure_reason(&OutboundSpecific::HLazy(Box::new(HLazyOptions {
                original_type: TYPE_SOCKS.into(),
                outbound: Some(Box::new(OutboundSpecific::SOCKS(Box::default()))),
                endpoint: None,
                held_outbound: None,
                held_endpoint: None,
                dependencies: Vec::new(),
            }))),
            INSECURE_PLAINTEXT
        );

        let xray_unverified: XrayOutboundOptions = serde_json::from_str(
            r#"{"xconfig":{"protocol":"vless","streamSettings":{"security":"tls","tlsSettings":{"allowInsecure":true}}}}"#,
        )
        .unwrap();
        assert_eq!(
            outbound_specific_insecure_reason(&OutboundSpecific::Xray(Box::new(xray_unverified))),
            INSECURE_TLS_UNVERIFIED
        );
        let xray_reality: XrayOutboundOptions = serde_json::from_str(
            r#"{"xconfig":{"outbounds":[{"protocol":"freedom"},{"protocol":"vless","streamSettings":{"security":"reality"}}]}}"#,
        )
        .unwrap();
        assert_eq!(
            outbound_specific_insecure_reason(&OutboundSpecific::Xray(Box::new(xray_reality))),
            ""
        );
    }
}
