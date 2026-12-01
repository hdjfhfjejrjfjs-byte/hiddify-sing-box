use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::badoption::{GoDuration, Listable, is_false};
use crate::protocol::{DialerOptions, ServerOptions};

pub const UTLS_FINGERPRINT_UNSAFE: &str = "unsafe";

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TLSFragmentOptions {
    #[serde(default, skip_serializing_if = "is_false")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub size: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sleep: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub method: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub range: String,
}

impl TLSFragmentOptions {
    pub fn is_empty(&self) -> bool {
        !self.enabled
            && self.size.is_empty()
            && self.sleep.is_empty()
            && self.method.is_empty()
            && self.range.is_empty()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TLSTricksOptions {
    #[serde(default, skip_serializing_if = "is_false")]
    pub mixedcase_sni: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub padding_mode: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub padding_size: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub padding_sni: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboundUTLSOptions {
    #[serde(default, skip_serializing_if = "is_false")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub fingerprint: String,
}

impl OutboundUTLSOptions {
    pub fn is_unsafe(&self) -> bool {
        self.enabled && self.fingerprint.trim().eq_ignore_ascii_case(UTLS_FINGERPRINT_UNSAFE)
    }

    pub fn uses_utls(&self) -> bool {
        self.enabled && !self.is_unsafe()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboundRealityOptions {
    #[serde(default, skip_serializing_if = "is_false")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub public_key: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub short_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub key_share: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboundRealityHandshakeOptions {
    #[serde(flatten)]
    pub server: ServerOptions,
    #[serde(flatten)]
    pub dialer: DialerOptions,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboundRealityOptions {
    #[serde(default, skip_serializing_if = "is_false")]
    pub enabled: bool,
    #[serde(default)]
    pub handshake: InboundRealityHandshakeOptions,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub private_key: String,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub short_id: Listable<String>,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub max_time_difference: GoDuration,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboundECHOptions {
    #[serde(default, skip_serializing_if = "is_false")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub config: Listable<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub config_path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub query_server_name: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub pq_signature_schemes_enabled: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub dynamic_record_sizing_disabled: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboundECHOptions {
    #[serde(default, skip_serializing_if = "is_false")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub key: Listable<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub key_path: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub pq_signature_schemes_enabled: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub dynamic_record_sizing_disabled: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboundACMEOptions {
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub domain: Listable<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub data_directory: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub default_server_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub email: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub provider: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub disable_http_challenge: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub disable_tls_alpn_challenge: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns01_challenge: Option<Value>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboundTLSOptions {
    #[serde(default, skip_serializing_if = "is_false")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub engine: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub disable_sni: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub server_name: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub insecure: bool,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub alpn: Listable<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub min_version: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub max_version: String,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub cipher_suites: Listable<String>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub curve_preferences: Listable<String>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub certificate: Listable<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub certificate_path: String,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub certificate_sha256: Listable<String>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub certificate_public_key_sha256: Listable<String>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub client_certificate: Listable<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub client_certificate_path: String,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub client_key: Listable<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub client_key_path: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub fragment: bool,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub fragment_fallback_delay: GoDuration,
    #[serde(default, skip_serializing_if = "is_false")]
    pub record_fragment: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub spoof: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub spoof_method: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub kernel_tx: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub kernel_rx: bool,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub handshake_timeout: GoDuration,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ech: Option<OutboundECHOptions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub utls: Option<OutboundUTLSOptions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reality: Option<OutboundRealityOptions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_tricks: Option<TLSTricksOptions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_fragment: Option<TLSFragmentOptions>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboundTLSOptions {
    #[serde(default, skip_serializing_if = "is_false")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub server_name: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub insecure: bool,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub alpn: Listable<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub min_version: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub max_version: String,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub cipher_suites: Listable<String>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub curve_preferences: Listable<String>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub certificate: Listable<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub certificate_path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub client_authentication: String,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub client_certificate: Listable<String>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub client_certificate_path: Listable<String>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub client_certificate_sha256: Listable<String>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub client_certificate_public_key_sha256: Listable<String>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub key: Listable<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub key_path: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub kernel_tx: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub kernel_rx: bool,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub handshake_timeout: GoDuration,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_provider: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acme: Option<InboundACMEOptions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ech: Option<InboundECHOptions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reality: Option<InboundRealityOptions>,
}

/// Moves a legacy `tls.tls_fragment` onto `dialer.tls_fragment` when the dialer's own
/// `tls_fragment` is disabled (`option/h_tls_fragment_migrate.go`).
pub fn migrate_tls_fragment(dialer: &mut DialerOptions, tls: Option<&OutboundTLSOptions>) {
    if dialer.tls_fragment.enabled {
        return;
    }
    if let Some(tls_opts) = tls {
        if let Some(ref frag) = tls_opts.tls_fragment {
            if frag.enabled {
                dialer.tls_fragment = frag.clone();
            }
        }
    }
}
