use std::collections::BTreeMap;
use std::fmt;
use std::ops::Deref;
use std::time::Duration;

use ipnet::IpNet;
use rand::Rng;
use serde::de::{self, Deserializer};
use serde::ser::Serializer;
use serde::{Deserialize, Serialize};

/// Strips JSONC `//` line comments, `/* ... */` block comments, and trailing commas
/// before `}` or `]` while preserving quoted string contents verbatim.
pub fn strip_jsonc(raw: &[u8]) -> Result<Vec<u8>, String> {
    let s = std::str::from_utf8(raw).map_err(|e| format!("invalid UTF-8 JSON: {e}"))?;
    let bytes = s.as_bytes();
    let mut no_comments = Vec::with_capacity(bytes.len());
    let mut i = 0;
    let mut in_str = false;

    while i < bytes.len() {
        if in_str {
            no_comments.push(bytes[i]);
            if bytes[i] == b'\\' && i + 1 < bytes.len() {
                i += 1;
                no_comments.push(bytes[i]);
            } else if bytes[i] == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }

        if bytes[i] == b'"' {
            in_str = true;
            no_comments.push(b'"');
            i += 1;
            continue;
        }

        if bytes[i] == b'/' && i + 1 < bytes.len() {
            if bytes[i + 1] == b'/' {
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            } else if bytes[i + 1] == b'*' {
                i += 2;
                let mut closed = false;
                while i + 1 < bytes.len() {
                    if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                        i += 2;
                        closed = true;
                        break;
                    }
                    if bytes[i] == b'\n' {
                        no_comments.push(b'\n');
                    }
                    i += 1;
                }
                if !closed {
                    return Err("unterminated /* block comment".into());
                }
                continue;
            }
        }

        no_comments.push(bytes[i]);
        i += 1;
    }

    // Second pass: strip trailing commas before `}` or `]` outside strings
    let mut out = Vec::with_capacity(no_comments.len());
    in_str = false;
    i = 0;
    while i < no_comments.len() {
        let b = no_comments[i];
        if in_str {
            out.push(b);
            if b == b'\\' && i + 1 < no_comments.len() {
                i += 1;
                out.push(no_comments[i]);
            } else if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_str = true;
            out.push(b);
            i += 1;
            continue;
        }
        if b == b',' {
            let mut look = i + 1;
            while look < no_comments.len() && no_comments[look].is_ascii_whitespace() {
                look += 1;
            }
            if look < no_comments.len()
                && (no_comments[look] == b'}' || no_comments[look] == b']')
            {
                i += 1;
                continue;
            }
        }
        out.push(b);
        i += 1;
    }
    Ok(out)
}

/// Matches `badoption.Listable[T]`: accepts either a single `T` or an array `[T, ...]`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Listable<T>(pub Vec<T>);

impl<T> Default for Listable<T> {
    fn default() -> Self {
        Self(Vec::new())
    }
}

impl<T> Listable<T> {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn into_vec(self) -> Vec<T> {
        self.0
    }
}

impl<T> Deref for Listable<T> {
    type Target = [T];
    fn deref(&self) -> &[T] {
        &self.0
    }
}

impl<T> From<Vec<T>> for Listable<T> {
    fn from(v: Vec<T>) -> Self {
        Self(v)
    }
}

impl<T: Serialize> Serialize for Listable<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if self.0.len() == 1 {
            self.0[0].serialize(serializer)
        } else {
            self.0.serialize(serializer)
        }
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Listable<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum OneOrMany<U> {
            Many(Vec<U>),
            One(U),
        }
        match OneOrMany::<T>::deserialize(deserializer)? {
            OneOrMany::Many(v) => Ok(Self(v)),
            OneOrMany::One(x) => Ok(Self(vec![x])),
        }
    }
}

/// Go `time.Duration` compatible signed nanosecond duration (`"500ms"`, `"1.5s"`, `"2m30s"`, `"1h"`, `"-1m"`, or integer seconds).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GoDuration(pub i64);

impl GoDuration {
    pub const ZERO: Self = Self(0);

    pub const fn from_secs(secs: i64) -> Self {
        Self(secs.saturating_mul(1_000_000_000))
    }

    pub const fn from_millis(ms: i64) -> Self {
        Self(ms.saturating_mul(1_000_000))
    }

    pub const fn is_zero(&self) -> bool {
        self.0 == 0
    }

    pub fn as_duration(self) -> Option<Duration> {
        if self.0 <= 0 {
            None
        } else {
            Some(Duration::from_nanos(self.0 as u64))
        }
    }

    pub fn parse_str(input: &str) -> Result<Self, String> {
        let s = input.trim();
        if s.is_empty() || s == "0" || s == "+0" || s == "-0" {
            return Ok(Self(0));
        }
        let (neg, mut rest) = if let Some(r) = s.strip_prefix('-') {
            (true, r)
        } else if let Some(r) = s.strip_prefix('+') {
            (false, r)
        } else {
            (false, s)
        };
        if rest.is_empty() {
            return Err(format!("invalid duration: {input:?}"));
        }
        // Bare integer fallback -> seconds (matches UDPTimeoutCompat)
        if rest.bytes().all(|b| b.is_ascii_digit()) {
            let secs: i64 = rest
                .parse()
                .map_err(|e| format!("invalid duration {input:?}: {e}"))?;
            let ns = secs.saturating_mul(1_000_000_000);
            return Ok(Self(if neg { -ns } else { ns }));
        }

        let mut total_ns: i128 = 0;
        while !rest.is_empty() {
            let num_end = rest
                .find(|c: char| !c.is_ascii_digit() && c != '.')
                .ok_or_else(|| format!("missing unit in duration {input:?}"))?;
            if num_end == 0 {
                return Err(format!("invalid duration segment in {input:?}"));
            }
            let num_str = &rest[..num_end];
            rest = &rest[num_end..];

            let unit_end = rest
                .find(|c: char| c.is_ascii_digit() || c == '.')
                .unwrap_or(rest.len());
            let unit_str = &rest[..unit_end];
            rest = &rest[unit_end..];

            let unit_ns: f64 = match unit_str {
                "ns" => 1.0,
                "us" | "µs" | "μs" => 1_000.0,
                "ms" => 1_000_000.0,
                "s" => 1_000_000_000.0,
                "m" => 60.0 * 1_000_000_000.0,
                "h" => 3600.0 * 1_000_000_000.0,
                "d" => 86_400.0 * 1_000_000_000.0,
                _ => return Err(format!("unknown duration unit {unit_str:?} in {input:?}")),
            };

            let val: f64 = num_str
                .parse()
                .map_err(|_| format!("invalid number {num_str:?} in duration {input:?}"))?;
            total_ns += (val * unit_ns).round() as i128;
        }

        let clamped = total_ns.clamp(0, i64::MAX as i128) as i64;
        Ok(Self(if neg { -clamped } else { clamped }))
    }
}

impl fmt::Display for GoDuration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0 == 0 {
            return write!(f, "0s");
        }
        let mut ns = self.0;
        if ns < 0 {
            write!(f, "-")?;
            ns = ns.saturating_neg();
        }
        let mut u = ns as u64;
        if u >= 3_600_000_000_000 && u.is_multiple_of(3_600_000_000_000) {
            return write!(f, "{}h", u / 3_600_000_000_000);
        }
        if u >= 60_000_000_000 && u.is_multiple_of(60_000_000_000) {
            return write!(f, "{}m", u / 60_000_000_000);
        }
        if u >= 1_000_000_000 && u.is_multiple_of(1_000_000_000) {
            return write!(f, "{}s", u / 1_000_000_000);
        }
        if u >= 1_000_000 && u.is_multiple_of(1_000_000) {
            return write!(f, "{}ms", u / 1_000_000);
        }
        if u >= 1_000 && u.is_multiple_of(1_000) {
            return write!(f, "{}us", u / 1_000);
        }
        let secs = u / 1_000_000_000;
        u %= 1_000_000_000;
        if secs > 0 {
            write!(f, "{secs}s")?;
        }
        if u > 0 {
            write!(f, "{u}ns")?;
        }
        Ok(())
    }
}

impl Serialize for GoDuration {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for GoDuration {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum NumOrStr {
            Int(i64),
            Str(String),
        }
        match NumOrStr::deserialize(deserializer)? {
            NumOrStr::Int(secs) => Ok(Self::from_secs(secs)),
            NumOrStr::Str(s) => Self::parse_str(&s).map_err(de::Error::custom),
        }
    }
}

/// Firewall routing mark (`uint32` or `"0x1234"`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct FwMark(pub u32);

impl<'de> Deserialize<'de> for FwMark {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum MarkRepr {
            Num(u32),
            Str(String),
        }
        match MarkRepr::deserialize(deserializer)? {
            MarkRepr::Num(v) => Ok(Self(v)),
            MarkRepr::Str(s) => {
                let t = s.trim();
                let parsed = if let Some(hex_s) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
                    u32::from_str_radix(hex_s, 16)
                } else {
                    t.parse::<u32>()
                }
                .map_err(|e| de::Error::custom(format!("invalid FwMark {s:?}: {e}")))?;
                Ok(Self(parsed))
            }
        }
    }
}

/// AmneziaWG range (`10` or `"10-30"`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct AwgRange(pub String);

impl AwgRange {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl<'de> Deserialize<'de> for AwgRange {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Repr {
            Num(u32),
            Str(String),
        }
        match Repr::deserialize(deserializer)? {
            Repr::Num(n) => Ok(Self(n.to_string())),
            Repr::Str(s) => Ok(Self(s)),
        }
    }
}

/// Xray range (`100` or `"100-1000"` or `{"from": 100, "to": 1000}`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct XrayRange {
    pub from: i64,
    pub to: i64,
}

impl XrayRange {
    pub const fn new(from: i64, to: i64) -> Self {
        Self { from, to }
    }

    pub const fn is_zero(&self) -> bool {
        self.from == 0 && self.to == 0
    }

    pub fn sample(self) -> i64 {
        if self.from >= self.to {
            self.from
        } else {
            rand::thread_rng().gen_range(self.from..=self.to)
        }
    }
}

impl Serialize for XrayRange {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if self.is_zero() {
            serializer.serialize_str("")
        } else if self.from == self.to {
            serializer.serialize_i64(self.from)
        } else {
            serializer.serialize_str(&format!("{}-{}", self.from, self.to))
        }
    }
}

impl<'de> Deserialize<'de> for XrayRange {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Repr {
            Num(i64),
            Str(String),
            Obj { from: i64, to: i64 },
        }
        match Repr::deserialize(deserializer)? {
            Repr::Num(n) => Ok(Self { from: n, to: n }),
            Repr::Obj { from, to } => Ok(Self { from, to }),
            Repr::Str(s) => {
                let t = s.trim();
                if t.is_empty() {
                    return Ok(Self::default());
                }
                if let Some((a, b)) = t.split_once('-') {
                    if !a.is_empty() {
                        let from: i64 = a
                            .trim()
                            .parse()
                            .map_err(|e| de::Error::custom(format!("invalid range start {t:?}: {e}")))?;
                        let to: i64 = b
                            .trim()
                            .parse()
                            .map_err(|e| de::Error::custom(format!("invalid range end {t:?}: {e}")))?;
                        if from > to {
                            return Err(de::Error::custom(format!("range from > to in {t:?}")));
                        }
                        return Ok(Self { from, to });
                    }
                }
                let single: i64 = t
                    .parse()
                    .map_err(|e| de::Error::custom(format!("invalid range {t:?}: {e}")))?;
                Ok(Self {
                    from: single,
                    to: single,
                })
            }
        }
    }
}

/// Network list (`"tcp"`, `"udp"`, or `["tcp", "udp"]`); empty means both TCP and UDP.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NetworkList(pub Vec<String>);

impl NetworkList {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn effective(&self) -> Vec<&str> {
        if self.0.is_empty() {
            vec!["tcp", "udp"]
        } else {
            self.0.iter().map(String::as_str).collect()
        }
    }

    pub fn supports_tcp(&self) -> bool {
        self.0.is_empty() || self.0.iter().any(|n| n.eq_ignore_ascii_case("tcp"))
    }

    pub fn supports_udp(&self) -> bool {
        self.0.is_empty() || self.0.iter().any(|n| n.eq_ignore_ascii_case("udp"))
    }
}

impl Serialize for NetworkList {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if self.0.len() == 1 {
            self.0[0].serialize(serializer)
        } else {
            self.0.serialize(serializer)
        }
    }
}

impl<'de> Deserialize<'de> for NetworkList {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let items = Listable::<String>::deserialize(deserializer)?.into_vec();
        let mut normalized = Vec::with_capacity(items.len());
        for item in items {
            if item.is_empty() {
                continue;
            }
            let low = item.to_ascii_lowercase();
            if low != "tcp" && low != "udp" {
                return Err(de::Error::custom(format!("unknown network: {item}")));
            }
            normalized.push(low);
        }
        Ok(Self(normalized))
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DomainStrategy {
    #[default]
    AsIs,
    PreferIPv4,
    PreferIPv6,
    IPv4Only,
    IPv6Only,
}

impl DomainStrategy {
    pub const fn is_default(&self) -> bool {
        matches!(self, Self::AsIs)
    }
}

impl Serialize for DomainStrategy {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let s = match self {
            Self::AsIs => "",
            Self::PreferIPv4 => "prefer_ipv4",
            Self::PreferIPv6 => "prefer_ipv6",
            Self::IPv4Only => "ipv4_only",
            Self::IPv6Only => "ipv6_only",
        };
        serializer.serialize_str(s)
    }
}

impl<'de> Deserialize<'de> for DomainStrategy {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        match s.as_str() {
            "" | "as_is" => Ok(Self::AsIs),
            "prefer_ipv4" => Ok(Self::PreferIPv4),
            "prefer_ipv6" => Ok(Self::PreferIPv6),
            "ipv4_only" => Ok(Self::IPv4Only),
            "ipv6_only" => Ok(Self::IPv6Only),
            other => Err(de::Error::custom(format!("unknown domain strategy: {other}"))),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum NetworkStrategy {
    #[default]
    Default,
    Fallback,
    Hybrid,
}

impl Serialize for NetworkStrategy {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let s = match self {
            Self::Default => "default",
            Self::Fallback => "fallback",
            Self::Hybrid => "hybrid",
        };
        serializer.serialize_str(s)
    }
}

impl<'de> Deserialize<'de> for NetworkStrategy {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        match s.as_str() {
            "" | "default" => Ok(Self::Default),
            "fallback" => Ok(Self::Fallback),
            "hybrid" => Ok(Self::Hybrid),
            other => Err(de::Error::custom(format!(
                "unknown network strategy: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum InterfaceType {
    #[default]
    Wifi,
    Cellular,
    Ethernet,
    Other,
}

impl Serialize for InterfaceType {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let s = match self {
            Self::Wifi => "wifi",
            Self::Cellular => "cellular",
            Self::Ethernet => "ethernet",
            Self::Other => "other",
        };
        serializer.serialize_str(s)
    }
}

impl<'de> Deserialize<'de> for InterfaceType {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        match s.as_str() {
            "wifi" => Ok(Self::Wifi),
            "cellular" => Ok(Self::Cellular),
            "ethernet" => Ok(Self::Ethernet),
            "other" => Ok(Self::Other),
            other => Err(de::Error::custom(format!(
                "unknown interface type: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum UDPNATBehavior {
    #[default]
    EndpointIndependent,
    AddressDependent,
    AddressAndPortDependent,
}

impl UDPNATBehavior {
    pub const fn is_default(&self) -> bool {
        matches!(self, Self::EndpointIndependent)
    }
}

impl Serialize for UDPNATBehavior {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let s = match self {
            Self::EndpointIndependent => "endpoint_independent",
            Self::AddressDependent => "address_dependent",
            Self::AddressAndPortDependent => "address_and_port_dependent",
        };
        serializer.serialize_str(s)
    }
}

impl<'de> Deserialize<'de> for UDPNATBehavior {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        match s.as_str() {
            "" | "endpoint_independent" => Ok(Self::EndpointIndependent),
            "address_dependent" => Ok(Self::AddressDependent),
            "address_and_port_dependent" => Ok(Self::AddressAndPortDependent),
            other => Err(de::Error::custom(format!(
                "unknown UDP NAT behavior: {other}"
            ))),
        }
    }
}

/// Byte size formatter/parser (`67108864` or `"64m"` / `"64mb"` / `"1g"` / `"512k"`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct MemoryBytes(pub u64);

impl<'de> Deserialize<'de> for MemoryBytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Repr {
            Num(u64),
            Str(String),
        }
        match Repr::deserialize(deserializer)? {
            Repr::Num(v) => Ok(Self(v)),
            Repr::Str(s) => {
                let t = s.trim().to_ascii_lowercase();
                let t = t.strip_suffix("ib").or_else(|| t.strip_suffix('b')).unwrap_or(&t);
                let (num_s, mult) = if let Some(n) = t.strip_suffix('k') {
                    (n, 1024u64)
                } else if let Some(n) = t.strip_suffix('m') {
                    (n, 1024 * 1024)
                } else if let Some(n) = t.strip_suffix('g') {
                    (n, 1024 * 1024 * 1024)
                } else if let Some(n) = t.strip_suffix('t') {
                    (n, 1024 * 1024 * 1024 * 1024)
                } else {
                    (t, 1)
                };
                let val: f64 = num_s
                    .trim()
                    .parse()
                    .map_err(|e| de::Error::custom(format!("invalid byte size {s:?}: {e}")))?;
                Ok(Self((val * (mult as f64)) as u64))
            }
        }
    }
}

/// IP prefix or single IP address (`"1.1.1.0/24"` or `"1.1.1.1"` -> `/32` or `/128`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Prefixable(pub IpNet);

impl Serialize for Prefixable {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0.to_string())
    }
}

impl<'de> Deserialize<'de> for Prefixable {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        if let Ok(net) = s.parse::<IpNet>() {
            return Ok(Self(net));
        }
        if let Ok(ip) = s.parse::<std::net::IpAddr>() {
            return Ok(Self(IpNet::from(ip)));
        }
        Err(de::Error::custom(format!(
            "invalid IP address or CIDR prefix: {s:?}"
        )))
    }
}

pub type HttpHeaderMap = BTreeMap<String, Listable<String>>;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UDPOverTCPOptions {
    pub enabled: bool,
    pub version: u8,
}

impl UDPOverTCPOptions {
    pub fn effective_version(&self) -> u8 {
        if self.version == 0 { 2 } else { self.version }
    }
}

impl Serialize for UDPOverTCPOptions {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if self.version == 0 || self.version == 2 {
            serializer.serialize_bool(self.enabled)
        } else {
            #[derive(Serialize)]
            struct Raw {
                enabled: bool,
                version: u8,
            }
            Raw {
                enabled: self.enabled,
                version: self.version,
            }
            .serialize(serializer)
        }
    }
}

impl<'de> Deserialize<'de> for UDPOverTCPOptions {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Obj {
            #[serde(default)]
            enabled: bool,
            #[serde(default)]
            version: u8,
        }
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Repr {
            Bool(bool),
            Obj(Obj),
        }
        match Repr::deserialize(deserializer)? {
            Repr::Bool(enabled) => Ok(Self {
                enabled,
                version: 0,
            }),
            Repr::Obj(o) => {
                if o.version != 0 && o.version != 1 && o.version != 2 {
                    return Err(de::Error::custom(format!(
                        "unsupported udp_over_tcp version: {}",
                        o.version
                    )));
                }
                Ok(Self {
                    enabled: o.enabled,
                    version: o.version,
                })
            }
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolverDiscoveryOptions {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub country: String,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub sample_ranges: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub want: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub concurrency: i32,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub pace: GoDuration,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct SmartPoolOptions {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub load_balance: String,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub deadline: GoDuration,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub per_attempt: GoDuration,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub probe_interval: GoDuration,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub down_after: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub duplicate: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discovery: Option<ResolverDiscoveryOptions>,
}

impl SmartPoolOptions {
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn is_enabled_or(opt: Option<&Self>, default: bool) -> bool {
        opt.map(|p| p.enabled).unwrap_or(default)
    }

    pub fn discovery_options(opt: Option<&Self>) -> ResolverDiscoveryOptions {
        opt.and_then(|p| p.discovery.clone()).unwrap_or_default()
    }
}

impl<'de> Deserialize<'de> for SmartPoolOptions {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            #[serde(default)]
            enabled: bool,
            #[serde(default)]
            load_balance: String,
            #[serde(default)]
            deadline: GoDuration,
            #[serde(default)]
            per_attempt: GoDuration,
            #[serde(default)]
            probe_interval: GoDuration,
            #[serde(default)]
            down_after: i32,
            #[serde(default)]
            duplicate: i32,
            #[serde(default)]
            discovery: Option<ResolverDiscoveryOptions>,
        }
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Repr {
            Bool(bool),
            Obj(Raw),
        }
        match Repr::deserialize(deserializer)? {
            Repr::Bool(enabled) => Ok(Self {
                enabled,
                ..Default::default()
            }),
            Repr::Obj(r) => Ok(Self {
                enabled: r.enabled,
                load_balance: r.load_balance,
                deadline: r.deadline,
                per_attempt: r.per_attempt,
                probe_interval: r.probe_interval,
                down_after: r.down_after,
                duplicate: r.duplicate,
                discovery: r.discovery,
            }),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DomainResolveOptions {
    pub server: String,
    pub timeout: GoDuration,
    pub strategy: DomainStrategy,
    pub disable_cache: bool,
    pub disable_optimistic_cache: bool,
    pub rewrite_ttl: Option<u32>,
    pub client_subnet: Option<Prefixable>,
}

impl Serialize for DomainResolveOptions {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if self.timeout.is_zero()
            && self.strategy.is_default()
            && !self.disable_cache
            && !self.disable_optimistic_cache
            && self.rewrite_ttl.is_none()
            && self.client_subnet.is_none()
        {
            serializer.serialize_str(&self.server)
        } else {
            #[derive(Serialize)]
            struct Raw<'a> {
                server: &'a str,
                #[serde(skip_serializing_if = "GoDuration::is_zero")]
                timeout: GoDuration,
                #[serde(skip_serializing_if = "DomainStrategy::is_default")]
                strategy: DomainStrategy,
                #[serde(skip_serializing_if = "is_false")]
                disable_cache: bool,
                #[serde(skip_serializing_if = "is_false")]
                disable_optimistic_cache: bool,
                #[serde(skip_serializing_if = "Option::is_none")]
                rewrite_ttl: Option<u32>,
                #[serde(skip_serializing_if = "Option::is_none")]
                client_subnet: Option<Prefixable>,
            }
            Raw {
                server: &self.server,
                timeout: self.timeout,
                strategy: self.strategy,
                disable_cache: self.disable_cache,
                disable_optimistic_cache: self.disable_optimistic_cache,
                rewrite_ttl: self.rewrite_ttl,
                client_subnet: self.client_subnet,
            }
            .serialize(serializer)
        }
    }
}

impl<'de> Deserialize<'de> for DomainResolveOptions {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            server: String,
            #[serde(default)]
            timeout: GoDuration,
            #[serde(default)]
            strategy: DomainStrategy,
            #[serde(default)]
            disable_cache: bool,
            #[serde(default)]
            disable_optimistic_cache: bool,
            #[serde(default)]
            rewrite_ttl: Option<u32>,
            #[serde(default)]
            client_subnet: Option<Prefixable>,
        }
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Repr {
            Str(String),
            Obj(Raw),
        }
        match Repr::deserialize(deserializer)? {
            Repr::Str(server) => Ok(Self {
                server,
                ..Default::default()
            }),
            Repr::Obj(r) => {
                if r.server.is_empty() {
                    return Err(de::Error::custom("empty domain_resolver.server"));
                }
                Ok(Self {
                    server: r.server,
                    timeout: r.timeout,
                    strategy: r.strategy,
                    disable_cache: r.disable_cache,
                    disable_optimistic_cache: r.disable_optimistic_cache,
                    rewrite_ttl: r.rewrite_ttl,
                    client_subnet: r.client_subnet,
                })
            }
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OptimisticDNSOptions {
    pub enabled: bool,
    pub timeout: GoDuration,
}

impl Serialize for OptimisticDNSOptions {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if self.timeout.is_zero() {
            serializer.serialize_bool(self.enabled)
        } else {
            #[derive(Serialize)]
            struct Raw {
                enabled: bool,
                timeout: GoDuration,
            }
            Raw {
                enabled: self.enabled,
                timeout: self.timeout,
            }
            .serialize(serializer)
        }
    }
}

impl<'de> Deserialize<'de> for OptimisticDNSOptions {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            #[serde(default)]
            enabled: bool,
            #[serde(default)]
            timeout: GoDuration,
        }
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Repr {
            Bool(bool),
            Obj(Raw),
        }
        match Repr::deserialize(deserializer)? {
            Repr::Bool(enabled) => Ok(Self {
                enabled,
                timeout: GoDuration::ZERO,
            }),
            Repr::Obj(r) => Ok(Self {
                enabled: r.enabled,
                timeout: r.timeout,
            }),
        }
    }
}

pub(crate) const fn is_false(b: &bool) -> bool {
    !*b
}

pub(crate) const fn is_zero_u8(v: &u8) -> bool {
    *v == 0
}

pub(crate) const fn is_zero_i32(v: &i32) -> bool {
    *v == 0
}

pub(crate) const fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}

pub(crate) const fn is_zero_u16(v: &u16) -> bool {
    *v == 0
}

pub(crate) const fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

pub(crate) const fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

pub(crate) fn is_zero_f64(v: &f64) -> bool {
    *v == 0.0
}

/// WireGuard / AmneziaWG `reserved` bytes (`[1, 2, 3]` or base64 `"AQID"`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReservedBytes(pub Vec<u8>);

impl ReservedBytes {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl Serialize for ReservedBytes {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for ReservedBytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Repr {
            Bytes(Vec<u8>),
            B64(String),
        }
        match Repr::deserialize(deserializer)? {
            Repr::Bytes(b) => Ok(Self(b)),
            Repr::B64(s) => {
                use base64::Engine as _;
                let decoded = base64::engine::general_purpose::STANDARD
                    .decode(s.trim())
                    .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(s.trim()))
                    .map_err(|e| de::Error::custom(format!("invalid reserved bytes: {e}")))?;
                Ok(Self(decoded))
            }
        }
    }
}
