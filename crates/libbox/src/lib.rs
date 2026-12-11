#![forbid(unsafe_code)]

//! Pure-Rust `libbox` & `daemon` SDK (`experimental/libbox` + `daemon`) for `hiddify-core`,
//! mobile extensions (Android VpnService / Apple NetworkExtension), and desktop hosts.

pub mod daemon;
pub mod platform;
pub mod report;
pub mod wire;

use std::fs;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;

use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use sing_box::{Box as SingBox, HotReloadResult};
use sing_box_option::Options;

pub use daemon::{
    CommandClient, CommandEndpoint, CommandServer, DaemonInstance, IpcRequest, IpcResponse,
    OutboundGroupItem, OutboundGroupSnapshot, StartedService, StatusSnapshot,
};
pub use platform::{
    ConnectionOwner, DefaultPlatformInterface, INTERFACE_TYPE_CELLULAR, INTERFACE_TYPE_ETHERNET,
    INTERFACE_TYPE_OTHER, INTERFACE_TYPE_WIFI, InterfaceUpdateListener, NetworkInterface,
    Notification, OverrideOptions, PlatformHooksBridge, PlatformInterface, PlatformUser, WIFIState,
    default_platform_interface,
};
pub use report::{
    CRASH_REPORTS_DIR, MAX_REPORTS, MAX_REPORTS_SIZE_BYTES, OOM_REPORTS_DIR, POWER_REPORTS_DIR,
    export_sanitized_report_dir, is_sensitive_report_file, is_text_report_file, prune_all_reports,
    prune_reports, sanitize_report_text,
};
pub use wire::{
    ErrorMessage, ImportRemoteProfile, MESSAGE_TYPE_ERROR, MESSAGE_TYPE_PROFILE_CONTENT,
    MESSAGE_TYPE_PROFILE_CONTENT_REQUEST, MESSAGE_TYPE_PROFILE_LIST, PROFILE_TYPE_ICLOUD,
    PROFILE_TYPE_LOCAL, PROFILE_TYPE_REMOTE, ProfileContent, ProfileContentRequest, ProfileDecoder,
    ProfileEncoder, ProfilePreview, decode_length_chunk, encode_chunked_message,
    generate_remote_profile_import_link, parse_remote_profile_import_link,
};

pub const DEFAULT_APPLE_NE_MEMORY_LIMIT: i64 = 42 * 1024 * 1024;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SetupOptions {
    pub base_path: String,
    pub working_path: String,
    pub temp_path: String,
    pub fix_android_stack: bool,
    pub command_server_listen_port: u16,
    pub command_server_secret: String,
    pub log_max_lines: usize,
    pub debug: bool,
    pub crash_report_source: String,
    pub app_version: String,
    pub app_marketing_version: String,
    pub oom_killer_enabled: bool,
    pub oom_killer_disabled: bool,
    pub oom_memory_limit: i64,
    pub power_report_enabled: bool,
    pub platform_metadata: String,
}

static GLOBAL_SETUP: RwLock<Option<SetupOptions>> = RwLock::new(None);

/// Applies `SetupOptions`, initializes working & temp directories, writes the `PlatformMetadata`
/// snapshot, and prunes stale diagnostic reports (`experimental/libbox/setup.go` + `h_report.go`).
pub fn setup(options: &SetupOptions) -> io::Result<()> {
    if !options.working_path.is_empty() {
        fs::create_dir_all(&options.working_path)?;
    }
    if !options.temp_path.is_empty() {
        fs::create_dir_all(&options.temp_path)?;
    }
    if !options.working_path.is_empty() && !options.crash_report_source.is_empty() {
        let snap_path = PathBuf::from(&options.working_path)
            .join(format!("PlatformMetadata-{}.json", options.crash_report_source));
        if serde_json::from_str::<serde_json::Value>(&options.platform_metadata).is_ok() {
            let _ = fs::write(&snap_path, options.platform_metadata.as_bytes());
        } else {
            let _ = fs::remove_file(&snap_path);
        }
    }
    if !options.working_path.is_empty() {
        prune_all_reports(&PathBuf::from(&options.working_path));
    }
    *GLOBAL_SETUP.write() = Some(options.clone());
    Ok(())
}

pub fn current_setup() -> Option<SetupOptions> {
    GLOBAL_SETUP.read().clone()
}

/// High-level standalone `BoxService` facade (`libbox.NewService` parity).
pub struct BoxService {
    inner: Arc<StartedService>,
    initial_config: String,
}

impl BoxService {
    pub fn new(
        config_content: impl Into<String>,
        platform: Option<Arc<dyn PlatformInterface>>,
    ) -> Result<Self, String> {
        let cfg = config_content.into();
        // Validate syntax up-front just like `libbox.NewService`
        let _ = Options::from_jsonc_str(&cfg).map_err(|e| format!("decode config: {e}"))?;
        let setup_cfg = current_setup().unwrap_or_default();
        let oom_limit = if setup_cfg.oom_memory_limit > 0 {
            setup_cfg.oom_memory_limit as u64
        } else {
            0
        };
        Ok(Self {
            inner: StartedService::new(platform, setup_cfg.oom_killer_enabled, oom_limit),
            initial_config: cfg,
        })
    }

    pub async fn start(&self) -> Result<(), String> {
        self.inner
            .start_or_reload_service(&self.initial_config, None)
            .await
    }

    pub async fn close(&self) -> Result<(), String> {
        self.inner.close_service().await
    }

    pub async fn hot_reload(&self, config_content: &str) -> Result<HotReloadResult, String> {
        let opts = Options::from_jsonc_str(config_content).map_err(|e| e.to_string())?;
        self.inner.hot_reload(&opts).await
    }

    pub async fn is_tun_changed(&self, config_content: &str) -> Result<bool, String> {
        let opts = Options::from_jsonc_str(config_content).map_err(|e| e.to_string())?;
        self.inner.is_tun_changed(&opts).await
    }

    pub fn pause(&self) {
        self.inner.pause();
    }

    pub fn wake(&self) {
        self.inner.wake();
    }

    pub fn reset_network(&self) {
        self.inner.reset_network();
    }

    pub fn started_service(&self) -> &Arc<StartedService> {
        &self.inner
    }
}

/// Validates a JSON/JSONC configuration string by constructing and closing a `SingBox` instance
/// (`libbox.CheckConfig` parity).
pub async fn check_config(config_content: &str) -> Result<(), String> {
    let options =
        Options::from_jsonc_str(config_content).map_err(|e| format!("decode config: {e}"))?;
    check_config_options(Some(&options)).await
}

pub async fn check_config_options(options: Option<&Options>) -> Result<(), String> {
    let Some(opts) = options else {
        return Err("invalid options: nil".into());
    };
    let b = SingBox::new(opts.clone())?;
    b.close().await
}

/// Parses and formats a JSON/JSONC configuration with 2-space indentation (`libbox.FormatConfig`).
pub fn format_config(config_content: &str) -> Result<String, String> {
    let options =
        Options::from_jsonc_str(config_content).map_err(|e| format!("decode config: {e}"))?;
    let mut formatted = serde_json::to_string_pretty(&options).map_err(|e| e.to_string())?;
    formatted.push('\n');
    Ok(formatted)
}

pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

pub fn runtime_version() -> String {
    format!(
        "rust (pure-rust tokio), {}/{}",
        std::env::consts::OS,
        std::env::consts::ARCH
    )
}

pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut val = bytes as f64;
    let mut idx = 0;
    while val >= 1000.0 && idx + 1 < UNITS.len() {
        val /= 1000.0;
        idx += 1;
    }
    if idx == 0 {
        format!("{bytes} B")
    } else {
        format!("{val:.2} {}", UNITS[idx])
    }
}

pub fn format_memory_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut val = bytes as f64;
    let mut idx = 0;
    while val >= 1024.0 && idx + 1 < UNITS.len() {
        val /= 1024.0;
        idx += 1;
    }
    if idx == 0 {
        format!("{bytes} B")
    } else {
        format!("{val:.2} {}", UNITS[idx])
    }
}

pub fn format_duration_ms(ms: u64) -> String {
    if ms < 1000 {
        format!("{ms}ms")
    } else if ms < 60_000 {
        format!("{:.2}s", (ms as f64) / 1000.0)
    } else {
        let mins = ms / 60_000;
        let secs = (ms % 60_000) / 1000;
        format!("{mins}m{secs}s")
    }
}

pub fn format_bitrate(bps: u64) -> String {
    format!("{}/s", format_bytes(bps))
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use flate2::Compression;
    use flate2::write::GzEncoder;

    use super::*;

    #[test]
    fn test_h_profile_and_error_wire_roundtrip() {
        // 1. ErrorMessage roundtrip (`TestH_ErrorMessageRoundTrip` parity)
        for text in ["", "boom", &"x".repeat(300), "unicode: مثال"] {
            let encoded = ErrorMessage {
                message: text.to_string(),
            }
            .encode();
            assert_eq!(encoded[0], MESSAGE_TYPE_ERROR);
            let decoded = ErrorMessage::decode(&encoded).unwrap();
            assert_eq!(decoded.message, text);
        }
        assert!(ErrorMessage::decode(&[]).is_err());
        assert!(ErrorMessage::decode(&[MESSAGE_TYPE_PROFILE_LIST, 0]).is_err());
        assert!(ErrorMessage::decode(&[MESSAGE_TYPE_ERROR, 10, b'a']).is_err());

        // 2. ProfileEncoder / ProfileDecoder (`TestH_ProfileListRoundTrip` parity)
        let mut enc = ProfileEncoder::new();
        let previews = vec![
            ProfilePreview {
                profile_id: 1,
                name: "local".into(),
                profile_type: PROFILE_TYPE_LOCAL,
            },
            ProfilePreview {
                profile_id: -7,
                name: String::new(),
                profile_type: PROFILE_TYPE_ICLOUD,
            },
            ProfilePreview {
                profile_id: 1i64 << 40,
                name: "r".repeat(200),
                profile_type: PROFILE_TYPE_REMOTE,
            },
        ];
        for p in &previews {
            enc.append(p.clone());
        }
        let raw_list = enc.encode();
        let mut dec = ProfileDecoder::new();
        dec.decode(&raw_list).unwrap();
        assert_eq!(dec.profiles(), previews.as_slice());

        // 3. ProfileContent v1 + legacy v0 (`TestH_ProfileContentRoundTrip` & `LegacyVersion0` parity)
        let cases = [
            ProfileContent {
                name: "local".into(),
                profile_type: PROFILE_TYPE_LOCAL,
                config: r#"{"log":{}}"#.into(),
                ..Default::default()
            },
            ProfileContent {
                name: "cloud".into(),
                profile_type: PROFILE_TYPE_ICLOUD,
                config: "{}".into(),
                remote_path: "/icloud/p.json".into(),
                ..Default::default()
            },
            ProfileContent {
                name: "remote".into(),
                profile_type: PROFILE_TYPE_REMOTE,
                config: "{}".into(),
                remote_path: "https://example.com/sub".into(),
                auto_update: true,
                auto_update_interval: 60,
                last_updated: 1_700_000_000,
            },
        ];
        for c in cases {
            let bytes = c.encode().unwrap();
            let got = ProfileContent::decode(&bytes).unwrap();
            assert_eq!(got, c);
        }

        // Legacy version 0 stream
        let mut v0_body = Vec::new();
        wire::write_var_string(&mut v0_body, "old");
        v0_body.extend_from_slice(&PROFILE_TYPE_ICLOUD.to_be_bytes());
        wire::write_var_string(&mut v0_body, "{}");
        wire::write_var_string(&mut v0_body, "/path");
        v0_body.push(1u8);
        v0_body.extend_from_slice(&42i64.to_be_bytes());
        let mut v0_raw = vec![MESSAGE_TYPE_PROFILE_CONTENT, 0u8];
        let mut gz = GzEncoder::new(v0_raw, Compression::default());
        gz.write_all(&v0_body).unwrap();
        v0_raw = gz.finish().unwrap();
        let decoded_v0 = ProfileContent::decode(&v0_raw).unwrap();
        assert_eq!(
            decoded_v0,
            ProfileContent {
                name: "old".into(),
                profile_type: PROFILE_TYPE_ICLOUD,
                config: "{}".into(),
                remote_path: "/path".into(),
                auto_update: true,
                auto_update_interval: 0,
                last_updated: 42,
            }
        );

        // 4. Chunked message & ProfileContentRequest + remote import link
        let req = ProfileContentRequest { profile_id: 99 };
        assert_eq!(
            ProfileContentRequest::decode(&req.encode()).unwrap().profile_id,
            99
        );
        let chunk = encode_chunked_message(b"hello");
        assert_eq!(decode_length_chunk(&chunk[..2]).unwrap(), 5);
        assert_eq!(&chunk[2..], b"hello");

        let link = generate_remote_profile_import_link("MySub", "https://sub.example.com/a");
        let parsed = parse_remote_profile_import_link(&link).unwrap();
        assert_eq!(parsed.name, "MySub");
        assert_eq!(parsed.url, "https://sub.example.com/a");
    }

    #[test]
    fn test_h_report_sanitize_and_prune() {
        let tmp = std::env::temp_dir().join(format!("libbox_rep_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let src = tmp.join("report");
        let dst = tmp.join("sanitized");
        fs::create_dir_all(&src).unwrap();

        fs::write(src.join("configuration.json"), r#"{"password":"hunter2"}"#).unwrap();
        fs::write(
            src.join("1.connections.json"),
            r#"[{"destination":"secret.example:443"}]"#,
        )
        .unwrap();
        fs::write(
            src.join("core.log"),
            "dial 203.0.113.7:443 via vless://b831381d-6324-4d53-ad4f-8cda48b30811@1.2.3.4:443?sni=x failed; token=abc123 user me@example.com at https://api.example.com/v1/reg?key=zz [2001:db8::1]:53",
        )
        .unwrap();
        fs::write(src.join("metadata.json"), r#"{"coreVersion": "1.15"}"#).unwrap();

        export_sanitized_report_dir(&src, &dst, true).unwrap();
        assert!(!dst.join("configuration.json").exists());
        assert!(!dst.join("1.connections.json").exists());
        assert_eq!(
            fs::read_to_string(dst.join("metadata.json")).unwrap(),
            r#"{"coreVersion": "1.15"}"#
        );
        let scrubbed_log = fs::read_to_string(dst.join("core.log")).unwrap();
        for secret in [
            "203.0.113.7",
            "1.2.3.4",
            "b831381d",
            "abc123",
            "me@example.com",
            "api.example.com",
            "zz",
            "2001:db8",
        ] {
            assert!(
                !scrubbed_log.contains(secret),
                "leaked {secret} in {scrubbed_log}"
            );
        }
        assert!(scrubbed_log.contains("failed"));

        // Verify `prune_reports` keeps <= MAX_REPORTS (32) and preserves newest
        let crash_dir = tmp.join(CRASH_REPORTS_DIR);
        for i in 0..38 {
            let d = crash_dir.join(format!("2026-11-30T10-00-{i:02}"));
            fs::create_dir_all(&d).unwrap();
            fs::write(d.join("crash.log"), "stack").unwrap();
        }
        prune_reports(&crash_dir);
        let remaining: Vec<String> = fs::read_dir(&crash_dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter_map(|e| e.file_name().into_string().ok())
            .collect();
        assert_eq!(remaining.len(), MAX_REPORTS);
        assert!(remaining.iter().any(|n| n == "2026-11-30T10-00-37"));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn test_h_command_server_and_client_ipc_hot_reload_e2e() {
        let tmp = std::env::temp_dir().join(format!("libbox_ipc_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let svc = StartedService::new(None, true, 50 * 1024 * 1024);
        let srv = CommandServer::new(Arc::clone(&svc), &tmp, 0, "topsecret");
        let ep = srv.start().await.unwrap();

        // Unauthenticated client must be rejected
        let bad_client = CommandClient::new(ep.clone(), "wrong-secret");
        assert!(bad_client.read_status().await.is_err());

        let client = CommandClient::new(ep, "topsecret");
        assert!(!client.read_status().await.unwrap().running);

        let cfg_1 = r#"{
            // JSONC comment supported seamlessly
            "log": { "level": "warn" },
            "outbounds": [
                { "type": "direct", "tag": "d-1" },
                { "type": "direct", "tag": "d-2" },
                { "type": "selector", "tag": "proxy", "outbounds": ["d-1", "d-2"], "default": "d-1" }
            ],
            "route": { "final": "proxy" }
        }"#;

        client.start_or_reload(cfg_1, None).await.unwrap();
        let st = client.read_status().await.unwrap();
        assert!(st.running);

        client.select_outbound("proxy", "d-2").await.unwrap();
        let groups = client.list_groups().await.unwrap();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].selected, "d-2");

        // Live hot-reload over IPC preserving OOM-killer service addition AND `d-2` selection!
        let cfg_2 = r#"{
            "log": { "level": "info" },
            "outbounds": [
                { "type": "direct", "tag": "d-1" },
                { "type": "direct", "tag": "d-2" },
                { "type": "direct", "tag": "d-3" },
                { "type": "selector", "tag": "proxy", "outbounds": ["d-1", "d-2", "d-3"], "default": "d-1" }
            ],
            "route": { "final": "proxy" }
        }"#;

        assert!(!client.is_tun_changed(cfg_2).await.unwrap());
        let hr = client.hot_reload(cfg_2).await.unwrap();
        assert_eq!(hr.outbounds.created, vec!["d-3".to_string()]);

        let groups_after = client.list_groups().await.unwrap();
        assert_eq!(groups_after[0].selected, "d-2");
        assert_eq!(groups_after[0].items.len(), 3);

        client.close_service().await.unwrap();
        assert!(!client.read_status().await.unwrap().running);

        srv.close().await;
        let _ = fs::remove_dir_all(&tmp);
    }
}
