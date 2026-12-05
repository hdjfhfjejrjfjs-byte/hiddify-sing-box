use std::collections::BTreeMap;

use serde::de::{self, Deserializer};
use serde::ser::Serializer;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::badoption::{
    DomainStrategy, GoDuration, HttpHeaderMap, Listable, XrayRange, is_false, is_zero_i32,
    is_zero_u16, is_zero_u32,
};
use crate::constant::{
    V2RAY_TRANSPORT_GRPC, V2RAY_TRANSPORT_HTTP, V2RAY_TRANSPORT_HTTPUPGRADE, V2RAY_TRANSPORT_KCP,
    V2RAY_TRANSPORT_KCP_ALIAS, V2RAY_TRANSPORT_QUIC, V2RAY_TRANSPORT_RAW, V2RAY_TRANSPORT_WS,
    V2RAY_TRANSPORT_XDRIVE, V2RAY_TRANSPORT_XHTTP,
};
use crate::protocol::ServerOptions;
use crate::tls::OutboundTLSOptions;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinalMaskItem {
    #[serde(rename = "type")]
    pub mask_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<Value>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinalMaskOptions {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tcp: Vec<FinalMaskItem>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub udp: Vec<FinalMaskItem>,
    #[serde(rename = "quicParams", default, skip_serializing_if = "Option::is_none")]
    pub quic_params: Option<Value>,
}

impl FinalMaskOptions {
    pub fn is_empty(&self) -> bool {
        self.tcp.is_empty() && self.udp.is_empty()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrutalOptions {
    #[serde(default, skip_serializing_if = "is_false")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub up_mbps: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub down_mbps: i32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboundMultiplexOptions {
    #[serde(default, skip_serializing_if = "is_false")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub padding: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub brutal: Option<BrutalOptions>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboundMultiplexOptions {
    #[serde(default, skip_serializing_if = "is_false")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub protocol: String,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub max_connections: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub min_streams: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub max_streams: i32,
    #[serde(default, skip_serializing_if = "is_false")]
    pub padding: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub brutal: Option<BrutalOptions>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct V2RayHTTPOptions {
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub host: Listable<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub method: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: HttpHeaderMap,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub idle_timeout: GoDuration,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub ping_timeout: GoDuration,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub version: i32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct V2RayWebsocketOptions {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub path: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: HttpHeaderMap,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub max_early_data: u32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub early_data_header_name: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct V2RayQUICOptions {}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct V2RayRawOptions {}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct V2RayGRPCOptions {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub service_name: String,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub idle_timeout: GoDuration,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub ping_timeout: GoDuration,
    #[serde(default, skip_serializing_if = "is_false")]
    pub permit_without_stream: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct V2RayHTTPUpgradeOptions {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub host: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub path: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: HttpHeaderMap,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct V2RayKCPOptions {
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub mtu: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub tti: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub uplink_capacity: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub downlink_capacity: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub cwnd_multiplier: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub max_sending_window: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct V2RayXDriveS3Options {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub endpoint: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub region: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub bucket: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_style: Option<bool>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct V2RayXDriveOptions {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub service: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub remote_folder: String,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub secrets: Listable<String>,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub segment_bytes: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub flush_interval_ms: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub poll_interval_ms: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub max_poll_interval_ms: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub session_ttl_seconds: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub concurrency: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub eager_window_ms: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub hole_timeout_ms: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s3: Option<V2RayXDriveS3Options>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xmux: Option<V2RayXHTTPXmuxOptions>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub fronting_address: String,
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub fronting_port: u16,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct V2RayXHTTPXmuxOptions {
    #[serde(default)]
    pub max_concurrency: XrayRange,
    #[serde(default)]
    pub max_connections: XrayRange,
    #[serde(default)]
    pub c_max_reuse_times: XrayRange,
    #[serde(default)]
    pub h_max_request_times: XrayRange,
    #[serde(default)]
    pub h_max_reusable_secs: XrayRange,
    #[serde(default)]
    pub h_keep_alive_period: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct V2RayXHTTPBaseOptions {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub host: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub path: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "DomainStrategy::is_default")]
    pub domain_strategy: DomainStrategy,
    #[serde(default)]
    pub x_padding_bytes: XrayRange,
    #[serde(default, skip_serializing_if = "is_false")]
    pub no_grpc_header: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub no_sse_header: bool,
    #[serde(default)]
    pub sc_max_each_post_bytes: XrayRange,
    #[serde(default)]
    pub sc_min_posts_interval_ms: XrayRange,
    #[serde(default)]
    pub sc_max_buffered_posts: i64,
    #[serde(default)]
    pub sc_stream_up_server_secs: XrayRange,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xmux: Option<V2RayXHTTPXmuxOptions>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub x_padding_obfs_mode: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub x_padding_key: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub x_padding_header: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub x_padding_placement: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub x_padding_method: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub uplink_http_method: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub session_placement: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub session_key: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub seq_placement: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub seq_key: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub uplink_data_placement: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub uplink_data_key: String,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub uplink_chunk_size: u32,
}

impl V2RayXHTTPBaseOptions {
    pub fn normalized_path(&self) -> String {
        let base = self.path.split('?').next().unwrap_or("");
        let mut p = if base.starts_with('/') {
            base.to_string()
        } else {
            format!("/{base}")
        };
        if !p.ends_with('/') {
            p.push('/');
        }
        p
    }

    pub fn normalized_query(&self) -> &str {
        self.path.split_once('?').map(|(_, q)| q).unwrap_or("")
    }

    pub fn validate_and_normalize(&mut self, mode: &str) -> Result<(), String> {
        if self.headers.keys().any(|k| k.eq_ignore_ascii_case("host")) {
            return Err(r#""headers" can't contain "host""#.into());
        }
        if self.x_padding_bytes.is_zero() {
            self.x_padding_bytes = XrayRange::new(100, 1000);
        }
        if self.x_padding_bytes.from <= 0 || self.x_padding_bytes.to <= 0 {
            return Err("xPaddingBytes cannot be disabled".into());
        }
        if self.x_padding_key.is_empty() {
            self.x_padding_key = "x_padding".into();
        }
        if self.x_padding_header.is_empty() {
            self.x_padding_header = "X-Padding".into();
        }
        match self.x_padding_placement.as_str() {
            "" => self.x_padding_placement = "queryInHeader".into(),
            "cookie" | "header" | "query" | "queryInHeader" => {}
            other => return Err(format!("unsupported padding placement: {other}")),
        }
        match self.x_padding_method.as_str() {
            "" => self.x_padding_method = "repeat-x".into(),
            "repeat-x" | "tokenish" => {}
            other => return Err(format!("unsupported padding method: {other}")),
        }
        match self.uplink_data_placement.as_str() {
            "" => self.uplink_data_placement = "body".into(),
            "body" => {}
            "cookie" | "header" => {
                if mode != "packet-up" {
                    return Err(format!(
                        "UplinkDataPlacement can be {} only in packet-up mode",
                        self.uplink_data_placement
                    ));
                }
            }
            other => return Err(format!("unsupported uplink data placement: {other}")),
        }
        if self.uplink_http_method.is_empty() {
            self.uplink_http_method = "POST".into();
        } else {
            self.uplink_http_method = self.uplink_http_method.to_ascii_uppercase();
        }
        if self.uplink_http_method == "GET" && mode != "packet-up" {
            return Err("uplinkHTTPMethod can be GET only in packet-up mode".into());
        }
        match self.session_placement.as_str() {
            "" => self.session_placement = "path".into(),
            "path" | "cookie" | "header" | "query" => {}
            other => return Err(format!("unsupported session placement: {other}")),
        }
        match self.seq_placement.as_str() {
            "" => self.seq_placement = "path".into(),
            "path" => {}
            "cookie" | "header" | "query" => {
                if self.session_placement == "path" {
                    return Err("SeqPlacement must be path when SessionPlacement is path".into());
                }
            }
            other => return Err(format!("unsupported seq placement: {other}")),
        }
        if self.session_placement != "path" && self.session_key.is_empty() {
            self.session_key = match self.session_placement.as_str() {
                "cookie" | "query" => "x_session".into(),
                "header" => "X-Session".into(),
                _ => String::new(),
            };
        }
        if self.seq_placement != "path" && self.seq_key.is_empty() {
            self.seq_key = match self.seq_placement.as_str() {
                "cookie" | "query" => "x_seq".into(),
                "header" => "X-Seq".into(),
                _ => String::new(),
            };
        }
        if self.uplink_data_placement != "body" && self.uplink_data_key.is_empty() {
            self.uplink_data_key = match self.uplink_data_placement.as_str() {
                "cookie" => "x_data".into(),
                "header" => "X-Data".into(),
                _ => String::new(),
            };
        }
        if self.uplink_chunk_size == 0 {
            self.uplink_chunk_size = match self.uplink_data_placement.as_str() {
                "cookie" => 3 * 1024,
                "header" => 4 * 1024,
                _ => 0,
            };
        } else if self.uplink_chunk_size < 64 {
            self.uplink_chunk_size = 64;
        }
        // H: Xray's default when xmux is unset or empty (`31966360f`): share 3 HTTP connections.
        if self
            .xmux
            .as_ref()
            .is_none_or(|x| *x == V2RayXHTTPXmuxOptions::default())
        {
            self.xmux = Some(V2RayXHTTPXmuxOptions {
                max_concurrency: XrayRange::default(),
                max_connections: XrayRange::new(3, 3),
                c_max_reuse_times: XrayRange::default(),
                h_max_request_times: XrayRange::new(600, 900),
                h_max_reusable_secs: XrayRange::new(1800, 3000),
                h_keep_alive_period: 0,
            });
        } else if let Some(ref xmux) = self.xmux {
            if xmux.max_connections.to > 0 && xmux.max_concurrency.to > 0 {
                return Err(
                    "maxConnections cannot be specified together with maxConcurrency".into(),
                );
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct V2RayXHTTPDownloadOptions {
    #[serde(flatten)]
    pub base: V2RayXHTTPBaseOptions,
    #[serde(flatten)]
    pub server: ServerOptions,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<OutboundTLSOptions>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detour: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct V2RayXHTTPOptions {
    pub mode: String,
    #[serde(flatten)]
    pub base: V2RayXHTTPBaseOptions,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download: Option<Box<V2RayXHTTPDownloadOptions>>,
}

impl<'de> Deserialize<'de> for V2RayXHTTPOptions {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Raw {
            #[serde(default)]
            mode: String,
            #[serde(flatten)]
            base: V2RayXHTTPBaseOptions,
            #[serde(default)]
            download: Option<Box<V2RayXHTTPDownloadOptions>>,
        }
        let mut raw = Raw::deserialize(deserializer)?;
        if raw.mode.is_empty() {
            raw.mode = "auto".into();
        }
        match raw.mode.as_str() {
            "auto" | "packet-up" | "stream-up" | "stream-one" => {}
            other => return Err(de::Error::custom(format!("unsupported mode: {other}"))),
        }
        raw.base
            .validate_and_normalize(&raw.mode)
            .map_err(de::Error::custom)?;
        if let Some(ref mut dl) = raw.download {
            dl.base
                .validate_and_normalize(&raw.mode)
                .map_err(de::Error::custom)?;
        }
        Ok(Self {
            mode: raw.mode,
            base: raw.base,
            download: raw.download,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum V2RayTransportOptions {
    Http(V2RayHTTPOptions),
    Websocket(V2RayWebsocketOptions),
    Quic(V2RayQUICOptions),
    Grpc(V2RayGRPCOptions),
    HttpUpgrade(V2RayHTTPUpgradeOptions),
    XHttp(Box<V2RayXHTTPOptions>),
    Raw(V2RayRawOptions),
    Kcp(V2RayKCPOptions),
    XDrive(Box<V2RayXDriveOptions>),
}

impl V2RayTransportOptions {
    pub fn transport_type(&self) -> &'static str {
        match self {
            Self::Http(_) => V2RAY_TRANSPORT_HTTP,
            Self::Websocket(_) => V2RAY_TRANSPORT_WS,
            Self::Quic(_) => V2RAY_TRANSPORT_QUIC,
            Self::Grpc(_) => V2RAY_TRANSPORT_GRPC,
            Self::HttpUpgrade(_) => V2RAY_TRANSPORT_HTTPUPGRADE,
            Self::XHttp(_) => V2RAY_TRANSPORT_XHTTP,
            Self::Raw(_) => V2RAY_TRANSPORT_RAW,
            Self::Kcp(_) => V2RAY_TRANSPORT_KCP,
            Self::XDrive(_) => V2RAY_TRANSPORT_XDRIVE,
        }
    }
}

impl Serialize for V2RayTransportOptions {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = match self {
            Self::Http(o) => serde_json::to_value(o),
            Self::Websocket(o) => serde_json::to_value(o),
            Self::Quic(o) => serde_json::to_value(o),
            Self::Grpc(o) => serde_json::to_value(o),
            Self::HttpUpgrade(o) => serde_json::to_value(o),
            Self::XHttp(o) => serde_json::to_value(o),
            Self::Raw(o) => serde_json::to_value(o),
            Self::Kcp(o) => serde_json::to_value(o),
            Self::XDrive(o) => serde_json::to_value(o),
        }
        .map_err(serde::ser::Error::custom)?;
        if let Value::Object(ref mut obj) = map {
            obj.insert(
                "type".into(),
                Value::String(self.transport_type().to_string()),
            );
        }
        map.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for V2RayTransportOptions {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let mut v = Value::deserialize(deserializer)?;
        let Some(obj) = v.as_object_mut() else {
            return Err(de::Error::custom("transport must be a JSON object"));
        };
        let t = obj
            .remove("type")
            .and_then(|val| val.as_str().map(str::to_string))
            .unwrap_or_default();
        let rest = Value::Object(std::mem::take(obj));
        match t.as_str() {
            V2RAY_TRANSPORT_HTTP => serde_json::from_value(rest)
                .map(Self::Http)
                .map_err(de::Error::custom),
            V2RAY_TRANSPORT_WS => serde_json::from_value(rest)
                .map(Self::Websocket)
                .map_err(de::Error::custom),
            V2RAY_TRANSPORT_QUIC => serde_json::from_value(rest)
                .map(Self::Quic)
                .map_err(de::Error::custom),
            V2RAY_TRANSPORT_GRPC => serde_json::from_value(rest)
                .map(Self::Grpc)
                .map_err(de::Error::custom),
            V2RAY_TRANSPORT_HTTPUPGRADE => serde_json::from_value(rest)
                .map(Self::HttpUpgrade)
                .map_err(de::Error::custom),
            V2RAY_TRANSPORT_XHTTP => serde_json::from_value(rest)
                .map(|x| Self::XHttp(Box::new(x)))
                .map_err(de::Error::custom),
            V2RAY_TRANSPORT_RAW => serde_json::from_value(rest)
                .map(Self::Raw)
                .map_err(de::Error::custom),
            V2RAY_TRANSPORT_KCP | V2RAY_TRANSPORT_KCP_ALIAS => serde_json::from_value(rest)
                .map(Self::Kcp)
                .map_err(de::Error::custom),
            V2RAY_TRANSPORT_XDRIVE => serde_json::from_value(rest)
                .map(|x| Self::XDrive(Box::new(x)))
                .map_err(de::Error::custom),
            "" => Err(de::Error::custom("missing transport type")),
            other => Err(de::Error::custom(format!("unknown transport type: {other}"))),
        }
    }
}
