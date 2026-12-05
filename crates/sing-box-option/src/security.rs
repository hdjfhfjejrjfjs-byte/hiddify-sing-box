use serde_json::{Map, Value};

use crate::constant::{
    INSECURE_NO_CIPHER, INSECURE_PLAINTEXT, INSECURE_TLS_UNVERIFIED, INSECURE_WEAK_CIPHER,
};
use crate::protocol::{
    Endpoint, EndpointSpecific, MASQUEOutboundTLSOptions, Outbound, OutboundSpecific,
};
use crate::tls::OutboundTLSOptions;

/// Classifies why an outbound's transport to its remote server can be inspected or modified in
/// transit, returning `""` when encrypted and authenticated, or one of `INSECURE_*`
/// (`"plaintext"`, `"no_cipher"`, `"weak_cipher"`, `"tls_insecure"`).
pub fn outbound_insecure_reason(outbound: &Outbound) -> &'static str {
    outbound_specific_insecure_reason(&outbound.specific)
}

pub fn outbound_specific_insecure_reason(specific: &OutboundSpecific) -> &'static str {
    match specific {
        OutboundSpecific::HLazy(lazy) => {
            if let Some(ref held) = lazy.held_outbound {
                return outbound_specific_insecure_reason(held);
            }
            if let Some(ref held_ep) = lazy.held_endpoint {
                return endpoint_specific_insecure_reason(held_ep);
            }
            if let Some(ref inner) = lazy.outbound {
                return outbound_specific_insecure_reason(inner);
            }
            if let Some(ref inner_ep) = lazy.endpoint {
                return endpoint_specific_insecure_reason(inner_ep);
            }
            ""
        }
        OutboundSpecific::SOCKS(_) => INSECURE_PLAINTEXT,
        OutboundSpecific::HTTP(o) => tls_insecure_reason(o.tls.as_ref()),
        OutboundSpecific::Shadowsocks(o) => shadowsocks_insecure_reason(&o.method),
        OutboundSpecific::ShadowsocksR(o) => shadowsocks_insecure_reason(&o.method),
        OutboundSpecific::VMess(o) => match o.security.as_str() {
            "none" | "zero" => tls_or_plain_insecure_reason(o.tls.as_ref(), INSECURE_NO_CIPHER),
            _ => "",
        },
        OutboundSpecific::VLESS(o) => {
            if vless_encrypted(&o.encryption) {
                ""
            } else {
                tls_insecure_reason(o.tls.as_ref())
            }
        }
        OutboundSpecific::Trojan(o) => tls_insecure_reason(o.tls.as_ref()),
        OutboundSpecific::AnyTLS(o) => tls_insecure_reason(o.tls.as_ref()),
        OutboundSpecific::Naive(o) => tls_insecure_reason(o.tls.as_ref()),
        OutboundSpecific::Hysteria(o) => tls_insecure_reason(o.tls.as_ref()),
        OutboundSpecific::Hysteria2(o) => tls_insecure_reason(o.tls.as_ref()),
        OutboundSpecific::TUIC(o) => tls_insecure_reason(o.tls.as_ref()),
        OutboundSpecific::Juicity(o) => {
            if !o.pinned_certchain_sha256.is_empty() {
                ""
            } else if let Some(ref t) = o.tls {
                let mut patched = t.clone();
                patched.enabled = true; // Juicity is always TLS
                tls_insecure_reason(Some(&patched))
            } else {
                ""
            }
        }
        OutboundSpecific::TrustTunnel(o) => tls_insecure_reason(o.tls.as_ref()),
        OutboundSpecific::MASQUE(o) => masque_insecure_reason(&o.tls),
        OutboundSpecific::Sudoku(o) => {
            if o.aead_method.eq_ignore_ascii_case("none") {
                if let Some(ref mask) = o.http_mask {
                    if mask.enabled {
                        if let Some(ref tls) = mask.tls {
                            if tls.enabled {
                                return tls_insecure_reason(Some(tls));
                            }
                        }
                    }
                }
                INSECURE_NO_CIPHER
            } else {
                ""
            }
        }
        OutboundSpecific::MasterDNS(o) => match o.encryption.trim().to_ascii_lowercase().as_str() {
            "none" | "0" => INSECURE_NO_CIPHER,
            "" | "xor" | "1" => INSECURE_WEAK_CIPHER,
            _ => "",
        },
        OutboundSpecific::Xray(o) => {
            if let Some(ref xcfg) = o.xconfig {
                return xray_insecure_reason(xcfg);
            }
            if let Some(ref raw) = o.xray_outbound_raw {
                return xray_insecure_reason(raw);
            }
            ""
        }
        _ => "",
    }
}

pub fn endpoint_insecure_reason(endpoint: &Endpoint) -> &'static str {
    endpoint_specific_insecure_reason(&endpoint.specific)
}

pub fn endpoint_specific_insecure_reason(specific: &EndpointSpecific) -> &'static str {
    match specific {
        EndpointSpecific::HLazy(lazy) => {
            if let Some(ref held_ep) = lazy.held_endpoint {
                return endpoint_specific_insecure_reason(held_ep);
            }
            if let Some(ref inner_ep) = lazy.endpoint {
                return endpoint_specific_insecure_reason(inner_ep);
            }
            ""
        }
        EndpointSpecific::MASQUEClient(o) => tls_insecure_reason(o.tls.as_ref()),
        EndpointSpecific::WARP(o) => {
            if let Some(ref masque) = o.masque {
                masque_insecure_reason(&masque.tls)
            } else {
                ""
            }
        }
        _ => "",
    }
}

pub fn tls_insecure_reason(tls: Option<&OutboundTLSOptions>) -> &'static str {
    let Some(t) = tls else {
        return INSECURE_PLAINTEXT;
    };
    if !t.enabled {
        return INSECURE_PLAINTEXT;
    }
    if let Some(ref reality) = t.reality {
        if reality.enabled {
            return "";
        }
    }
    if t.insecure && t.certificate_sha256.is_empty() && t.certificate_public_key_sha256.is_empty() {
        return INSECURE_TLS_UNVERIFIED;
    }
    ""
}

fn tls_or_plain_insecure_reason(
    tls: Option<&OutboundTLSOptions>,
    plain: &'static str,
) -> &'static str {
    let r = tls_insecure_reason(tls);
    if r == INSECURE_PLAINTEXT { plain } else { r }
}

pub fn shadowsocks_insecure_reason(method: &str) -> &'static str {
    match method.to_ascii_lowercase().as_str() {
        "" | "none" | "plain" | "dummy" => INSECURE_NO_CIPHER,
        "table" | "rc4" => INSECURE_WEAK_CIPHER,
        _ => "",
    }
}

pub fn vless_encrypted(encryption: &str) -> bool {
    let trimmed = encryption.trim();
    !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("none")
}

pub fn masque_insecure_reason(tls: &MASQUEOutboundTLSOptions) -> &'static str {
    if tls.insecure && tls.certificate_public_key_sha256.is_empty() {
        INSECURE_TLS_UNVERIFIED
    } else {
        ""
    }
}

pub fn xray_insecure_reason(config: &Map<String, Value>) -> &'static str {
    let outbound = if let Some(Value::Array(outbounds)) = config.get("outbounds") {
        let mut found = None;
        for item in outbounds {
            let Some(candidate) = item.as_object() else {
                continue;
            };
            let proto = candidate
                .get("protocol")
                .and_then(Value::as_str)
                .unwrap_or("");
            if matches!(proto, "" | "freedom" | "blackhole" | "dns" | "loopback") {
                continue;
            }
            found = Some(candidate);
            break;
        }
        let Some(c) = found else {
            return "";
        };
        c
    } else {
        config
    };

    let protocol = outbound
        .get("protocol")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    let settings = outbound.get("settings").and_then(Value::as_object);
    let stream_settings = outbound.get("streamSettings").and_then(Value::as_object);

    let mut plain = INSECURE_PLAINTEXT;
    match protocol.as_str() {
        "vless" => {
            if vless_encrypted(xray_user_field(settings, "encryption")) {
                return "";
            }
        }
        "trojan" | "socks" | "http" => {}
        "vmess" => match xray_user_field(settings, "security")
            .to_ascii_lowercase()
            .as_str()
        {
            "none" | "zero" => plain = INSECURE_NO_CIPHER,
            _ => return "",
        },
        "shadowsocks" => {
            let mut method = settings
                .and_then(|s| s.get("method"))
                .and_then(Value::as_str)
                .unwrap_or("");
            if method.is_empty() {
                if let Some(servers) = settings
                    .and_then(|s| s.get("servers"))
                    .and_then(Value::as_array)
                {
                    if let Some(first) = servers.first().and_then(Value::as_object) {
                        method = first.get("method").and_then(Value::as_str).unwrap_or("");
                    }
                }
            }
            let r = shadowsocks_insecure_reason(method);
            if r.is_empty() {
                return "";
            }
            plain = r;
        }
        _ => return "",
    }

    let security = stream_settings
        .and_then(|s| s.get("security"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    match security.as_str() {
        "reality" => "",
        "tls" => {
            let tls_settings = stream_settings
                .and_then(|s| s.get("tlsSettings"))
                .and_then(Value::as_object);
            let insecure = tls_settings
                .and_then(|t| t.get("allowInsecure"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if !insecure {
                return "";
            }
            if let Some(ts) = tls_settings {
                for pin in [
                    "pinnedPeerCertSha256",
                    "pinnedPeerCertificateChainSha256",
                    "pinnedPeerCertificatePublicKeySha256",
                    "pinnedPeerPublicKeySha256",
                ] {
                    if let Some(val) = ts.get(pin) {
                        match val {
                            Value::Null => {}
                            Value::String(s) if !s.is_empty() => return "",
                            Value::Array(a) if !a.is_empty() => return "",
                            Value::Bool(_) | Value::Number(_) | Value::Object(_) => return "",
                            _ => {}
                        }
                    }
                }
            }
            INSECURE_TLS_UNVERIFIED
        }
        _ => plain,
    }
}

fn xray_user_field<'a>(settings: Option<&'a Map<String, Value>>, field: &str) -> &'a str {
    let Some(s) = settings else {
        return "";
    };
    if let Some(val) = s.get(field).and_then(Value::as_str) {
        return val;
    }
    s.get("vnext")
        .and_then(Value::as_array)
        .and_then(|v| v.first())
        .and_then(Value::as_object)
        .and_then(|srv| srv.get("users"))
        .and_then(Value::as_array)
        .and_then(|u| u.first())
        .and_then(Value::as_object)
        .and_then(|user| user.get(field))
        .and_then(Value::as_str)
        .unwrap_or("")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::JuicityOutboundOptions;

    #[test]
    fn test_juicity_and_xhttp_options_parity() {
        let verified = OutboundSpecific::Juicity(Box::default());
        assert_eq!(outbound_specific_insecure_reason(&verified), "");

        let insecure = OutboundSpecific::Juicity(Box::new(JuicityOutboundOptions {
            tls: Some(OutboundTLSOptions {
                insecure: true,
                ..Default::default()
            }),
            ..Default::default()
        }));
        assert_eq!(
            outbound_specific_insecure_reason(&insecure),
            INSECURE_TLS_UNVERIFIED
        );

        let pinned = OutboundSpecific::Juicity(Box::new(JuicityOutboundOptions {
            pinned_certchain_sha256: "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff".into(),
            tls: Some(OutboundTLSOptions {
                insecure: true,
                ..Default::default()
            }),
            ..Default::default()
        }));
        assert_eq!(outbound_specific_insecure_reason(&pinned), "");

        // XHTTP default xmux (`31966360f`): unset and empty `{}` both default to `max_connections = 3..3`
        for raw in [
            r#"{"type":"xhttp","path":"/a"}"#,
            r#"{"type":"xhttp","path":"/a","xmux":{}}"#,
        ] {
            let parsed: crate::transport::V2RayTransportOptions =
                serde_json::from_str(raw).unwrap();
            let crate::transport::V2RayTransportOptions::XHttp(xh) = parsed else {
                panic!("expected XHttp");
            };
            let xmux = xh.base.xmux.expect("xmux must be populated");
            assert_eq!(xmux.max_connections.from, 3);
            assert_eq!(xmux.max_connections.to, 3);
            assert_eq!(xmux.max_concurrency.from, 0);
            assert_eq!(xmux.max_concurrency.to, 0);
        }
    }
}
