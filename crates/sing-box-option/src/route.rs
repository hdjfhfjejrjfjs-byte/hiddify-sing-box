use std::collections::BTreeMap;
use std::path::Path;

use serde::de::{self, Deserializer};
use serde::ser::Serializer;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

use crate::badoption::{
    DomainResolveOptions, DomainStrategy, FwMark, GoDuration, InterfaceType, Listable,
    NetworkStrategy, Prefixable, is_false, is_zero_i32, is_zero_u16, is_zero_u32,
};
use crate::constant::{
    REJECT_METHOD_DEFAULT, REJECT_METHOD_DROP, REJECT_METHOD_REPLY, RULE_ACTION_BYPASS,
    RULE_ACTION_HIJACK_DNS, RULE_ACTION_REJECT, RULE_ACTION_RESOLVE, RULE_ACTION_ROUTE,
    RULE_ACTION_ROUTE_OPTIONS, RULE_ACTION_SNIFF, RULE_SET_FORMAT_BINARY, RULE_SET_FORMAT_SOURCE,
    RULE_SET_TAG_PLACEHOLDER, RULE_SET_TYPE_INLINE, RULE_SET_TYPE_LOCAL, RULE_SET_TYPE_REMOTE,
    RULE_TYPE_DEFAULT, RULE_TYPE_LOGICAL,
};
use crate::dns::DNSQueryType;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawRouteOptionsActionOptions {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub override_address: String,
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub override_port: u16,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub override_tunnel_destination: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_strategy: Option<NetworkStrategy>,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub fallback_delay: u32,
    #[serde(default, skip_serializing_if = "is_false")]
    pub udp_disable_domain_unmapping: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub udp_connect: bool,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub udp_timeout: GoDuration,
    #[serde(default, skip_serializing_if = "is_false")]
    pub tls_fragment: bool,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub tls_fragment_fallback_delay: GoDuration,
    #[serde(default, skip_serializing_if = "is_false")]
    pub tls_record_fragment: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tls_spoof: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tls_spoof_method: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteActionOptions {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub outbound: String,
    #[serde(flatten)]
    pub options: RawRouteOptionsActionOptions,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RejectActionOptions {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub method: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub no_drop: bool,
}

impl RejectActionOptions {
    pub fn effective_method(&self) -> &str {
        if self.method.is_empty() {
            REJECT_METHOD_DEFAULT
        } else {
            &self.method
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        match self.effective_method() {
            REJECT_METHOD_DEFAULT | REJECT_METHOD_DROP | REJECT_METHOD_REPLY => {}
            other => return Err(format!("unknown reject method: {other}")),
        }
        if self.effective_method() == REJECT_METHOD_DROP && self.no_drop {
            return Err("no_drop is not available in current context".into());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteActionSniff {
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub sniffer: Listable<String>,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub timeout: GoDuration,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteActionResolve {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub server: String,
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
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleAction {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub action: String,
    #[serde(flatten)]
    pub route: RouteActionOptions,
    #[serde(flatten)]
    pub reject: RejectActionOptions,
    #[serde(flatten)]
    pub sniff: RouteActionSniff,
    #[serde(flatten)]
    pub resolve: RouteActionResolve,
}

impl RuleAction {
    pub fn effective_action(&self) -> &str {
        if self.action.is_empty() {
            RULE_ACTION_ROUTE
        } else {
            &self.action
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        let act = self.effective_action();
        match act {
            RULE_ACTION_ROUTE
            | RULE_ACTION_ROUTE_OPTIONS
            | RULE_ACTION_BYPASS
            | RULE_ACTION_REJECT
            | RULE_ACTION_HIJACK_DNS
            | RULE_ACTION_SNIFF
            | RULE_ACTION_RESOLVE => {}
            other => return Err(format!("unknown rule action: {other}")),
        }
        if act == RULE_ACTION_ROUTE_OPTIONS {
            if self.route.options == RawRouteOptionsActionOptions::default() {
                return Err("empty route option action".into());
            }
            if self.route.options.tls_fragment && self.route.options.tls_record_fragment {
                return Err("`tls_fragment` and `tls_record_fragment` are mutually exclusive".into());
            }
        }
        self.reject.validate()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawDefaultRule {
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub inbound: Listable<String>,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub ip_version: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ipv6_unavailable_via: String,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub network: Listable<String>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub auth_user: Listable<String>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub protocol: Listable<String>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub client: Listable<String>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub domain: Listable<String>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub domain_suffix: Listable<String>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub domain_keyword: Listable<String>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub domain_regex: Listable<String>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub geosite: Listable<String>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub source_geoip: Listable<String>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub geoip: Listable<String>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub source_ip_cidr: Listable<Prefixable>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub source_ip_is_private: bool,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub ip_cidr: Listable<Prefixable>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub ip_is_private: bool,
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
    #[serde(default, skip_serializing_if = "is_false")]
    pub rule_set_ipcidr_match_source: bool,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub tunnel_source: Listable<String>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub tunnel_destination: Listable<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub invert: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rule {
    Default {
        rule: Box<RawDefaultRule>,
        action: Box<RuleAction>,
    },
    Logical {
        mode: String,
        rules: Vec<Rule>,
        invert: bool,
        action: Box<RuleAction>,
    },
}

fn parse_rule_value(mut v: Value, nested: bool) -> Result<Rule, String> {
    let Some(obj) = v.as_object_mut() else {
        return Err("Rule must be a JSON object".into());
    };
    if nested && (obj.contains_key("action") || obj.contains_key("outbound")) {
        return Err("nested rules must not contain rule actions".into());
    }
    let rtype = obj
        .remove("type")
        .and_then(|val| val.as_str().map(str::to_string))
        .unwrap_or_default();
    match rtype.as_str() {
        "" | RULE_TYPE_DEFAULT => {
            let val = Value::Object(std::mem::take(obj));
            let rule: RawDefaultRule =
                serde_json::from_value(val.clone()).map_err(|e| e.to_string())?;
            let action = if nested {
                RuleAction::default()
            } else {
                let a: RuleAction = serde_json::from_value(val).map_err(|e| e.to_string())?;
                a.validate()?;
                a
            };
            Ok(Rule::Default {
                rule: Box::new(rule),
                action: Box::new(action),
            })
        }
        RULE_TYPE_LOGICAL => {
            let mode = obj
                .remove("mode")
                .and_then(|val| val.as_str().map(str::to_string))
                .unwrap_or_default();
            let rules_arr = obj
                .remove("rules")
                .and_then(|val| val.as_array().cloned())
                .unwrap_or_default();
            let invert = obj
                .remove("invert")
                .and_then(|val| val.as_bool())
                .unwrap_or(false);
            let mut sub_rules = Vec::with_capacity(rules_arr.len());
            for sub in rules_arr {
                sub_rules.push(parse_rule_value(sub, true)?);
            }
            let action = if nested {
                RuleAction::default()
            } else {
                let a: RuleAction = serde_json::from_value(Value::Object(std::mem::take(obj)))
                    .map_err(|e| e.to_string())?;
                a.validate()?;
                a
            };
            Ok(Rule::Logical {
                mode,
                rules: sub_rules,
                invert,
                action: Box::new(action),
            })
        }
        other => Err(format!("unknown rule type: {other}")),
    }
}

impl Serialize for Rule {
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

impl<'de> Deserialize<'de> for Rule {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let v = Value::deserialize(deserializer)?;
        parse_rule_value(v, false).map_err(de::Error::custom)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DefaultHeadlessRule {
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub query_type: Listable<DNSQueryType>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub network: Listable<String>,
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
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub ip_cidr: Listable<Prefixable>,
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
    pub network_interface_address: BTreeMap<InterfaceType, Listable<Prefixable>>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub default_interface_address: Listable<Prefixable>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub tunnel_source: Listable<String>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub tunnel_destination: Listable<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub invert: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeadlessRule {
    Default(Box<DefaultHeadlessRule>),
    Logical {
        mode: String,
        rules: Vec<HeadlessRule>,
        invert: bool,
    },
}

impl Serialize for HeadlessRule {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Default(d) => d.serialize(serializer),
            Self::Logical {
                mode,
                rules,
                invert,
            } => {
                #[derive(Serialize)]
                struct Raw<'a> {
                    #[serde(rename = "type")]
                    t: &'static str,
                    mode: &'a str,
                    rules: &'a [HeadlessRule],
                    #[serde(skip_serializing_if = "is_false")]
                    invert: bool,
                }
                Raw {
                    t: RULE_TYPE_LOGICAL,
                    mode,
                    rules,
                    invert: *invert,
                }
                .serialize(serializer)
            }
        }
    }
}

impl<'de> Deserialize<'de> for HeadlessRule {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let mut v = Value::deserialize(deserializer)?;
        let Some(obj) = v.as_object_mut() else {
            return Err(de::Error::custom("HeadlessRule must be an object"));
        };
        let rtype = obj
            .remove("type")
            .and_then(|val| val.as_str().map(str::to_string))
            .unwrap_or_default();
        match rtype.as_str() {
            "" | RULE_TYPE_DEFAULT => serde_json::from_value(Value::Object(std::mem::take(obj)))
                .map(|r| Self::Default(Box::new(r)))
                .map_err(de::Error::custom),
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
                let rules: Vec<HeadlessRule> =
                    serde_json::from_value(rules_val).map_err(de::Error::custom)?;
                Ok(Self::Logical {
                    mode,
                    rules,
                    invert,
                })
            }
            other => Err(de::Error::custom(format!("unknown rule type: {other}"))),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlainRuleSetCompat {
    pub version: u8,
    #[serde(default)]
    pub rules: Vec<HeadlessRule>,
}

fn infer_ruleset_format(path_or_url: &str) -> &'static str {
    let path_part = Url::parse(path_or_url)
        .ok()
        .map(|u| u.path().to_string())
        .unwrap_or_else(|| path_or_url.to_string());
    match Path::new(&path_part)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
    {
        "json" => RULE_SET_FORMAT_SOURCE,
        "srs" => RULE_SET_FORMAT_BINARY,
        _ => "",
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalRuleSet {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub path: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteRuleSet {
    pub url: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub initial_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_client: Option<Value>,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub update_interval: GoDuration,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub download_detour: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleSetSpecific {
    Inline { rules: Vec<HeadlessRule> },
    Local(LocalRuleSet),
    Remote(RemoteRuleSet),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleSet {
    pub ruleset_type: String,
    pub tag: Listable<String>,
    pub format: String,
    pub specific: RuleSetSpecific,
}

impl Serialize for RuleSet {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut m = serde_json::Map::new();
        if self.ruleset_type != RULE_SET_TYPE_INLINE && !self.ruleset_type.is_empty() {
            m.insert("type".into(), Value::String(self.ruleset_type.clone()));
        }
        m.insert(
            "tag".into(),
            serde_json::to_value(&self.tag).map_err(serde::ser::Error::custom)?,
        );
        if !self.format.is_empty() && self.ruleset_type != RULE_SET_TYPE_INLINE {
            m.insert("format".into(), Value::String(self.format.clone()));
        }
        let inner = match &self.specific {
            RuleSetSpecific::Inline { rules } => {
                let mut im = serde_json::Map::new();
                im.insert(
                    "rules".into(),
                    serde_json::to_value(rules).map_err(serde::ser::Error::custom)?,
                );
                Value::Object(im)
            }
            RuleSetSpecific::Local(l) => {
                serde_json::to_value(l).map_err(serde::ser::Error::custom)?
            }
            RuleSetSpecific::Remote(r) => {
                serde_json::to_value(r).map_err(serde::ser::Error::custom)?
            }
        };
        if let Value::Object(im) = inner {
            for (k, val) in im {
                m.insert(k, val);
            }
        }
        Value::Object(m).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for RuleSet {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let mut v = Value::deserialize(deserializer)?;
        let Some(obj) = v.as_object_mut() else {
            return Err(de::Error::custom("rule_set must be an object"));
        };
        let mut rtype = obj
            .remove("type")
            .and_then(|val| val.as_str().map(str::to_string))
            .unwrap_or_default();
        if rtype.is_empty() {
            rtype = RULE_SET_TYPE_INLINE.into();
        }
        let tag_val = obj
            .remove("tag")
            .ok_or_else(|| de::Error::custom("missing tag"))?;
        let tag: Listable<String> = serde_json::from_value(tag_val).map_err(de::Error::custom)?;
        if tag.is_empty() || tag.iter().any(String::is_empty) {
            return Err(de::Error::custom("missing tag"));
        }
        let mut format = obj
            .remove("format")
            .and_then(|val| val.as_str().map(str::to_string))
            .unwrap_or_default();

        let rest = Value::Object(std::mem::take(obj));
        let specific = match rtype.as_str() {
            RULE_SET_TYPE_INLINE => {
                if tag.len() > 1 {
                    return Err(de::Error::custom(
                        "inline rule-set does not support multiple tags",
                    ));
                }
                format.clear();
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct InlineRaw {
                    #[serde(default)]
                    rules: Vec<HeadlessRule>,
                }
                let ir: InlineRaw = serde_json::from_value(rest).map_err(de::Error::custom)?;
                RuleSetSpecific::Inline { rules: ir.rules }
            }
            RULE_SET_TYPE_LOCAL => {
                let loc: LocalRuleSet = serde_json::from_value(rest).map_err(de::Error::custom)?;
                if format.is_empty() {
                    format = infer_ruleset_format(&loc.path).to_string();
                }
                if format != RULE_SET_FORMAT_SOURCE && format != RULE_SET_FORMAT_BINARY {
                    return Err(de::Error::custom(if format.is_empty() {
                        "missing format".to_string()
                    } else {
                        format!("unknown rule-set format: {format}")
                    }));
                }
                if tag.len() > 1 && !loc.path.contains(RULE_SET_TAG_PLACEHOLDER) {
                    return Err(de::Error::custom("missing {tag} placeholder in path"));
                }
                RuleSetSpecific::Local(loc)
            }
            RULE_SET_TYPE_REMOTE => {
                let rem: RemoteRuleSet = serde_json::from_value(rest).map_err(de::Error::custom)?;
                if format.is_empty() {
                    format = infer_ruleset_format(&rem.url).to_string();
                }
                if format != RULE_SET_FORMAT_SOURCE && format != RULE_SET_FORMAT_BINARY {
                    return Err(de::Error::custom(if format.is_empty() {
                        "missing format".to_string()
                    } else {
                        format!("unknown rule-set format: {format}")
                    }));
                }
                if tag.len() > 1 {
                    if !rem.url.contains(RULE_SET_TAG_PLACEHOLDER) {
                        return Err(de::Error::custom("missing {tag} placeholder in url"));
                    }
                    if !rem.initial_path.is_empty()
                        && !rem.initial_path.contains(RULE_SET_TAG_PLACEHOLDER)
                    {
                        return Err(de::Error::custom(
                            "missing {tag} placeholder in initial_path",
                        ));
                    }
                }
                RuleSetSpecific::Remote(rem)
            }
            other => return Err(de::Error::custom(format!("unknown rule-set type: {other}"))),
        };

        Ok(Self {
            ruleset_type: rtype,
            tag,
            format,
            specific,
        })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeoResourceOptions {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub download_url: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub download_detour: String,
}

fn default_blocklist_entry_enabled() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlocklistEntryOptions {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub id: String,
    /// `"ip"`, `"cidr"`, `"domain"`, `"domain_suffix"`, `"asn"`, or `"org"`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub kind: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub value: String,
    #[serde(default = "default_blocklist_entry_enabled")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
    /// Optional expanded IP/CIDR prefixes associated with this entry (e.g., BGP prefixes for
    /// `"asn"` / `"org"`, or cached resolved IPs for `"domain"`). Any hit on these prefixes
    /// increments this entry's hit counter directly.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prefixes: Vec<String>,
}

impl Default for BlocklistEntryOptions {
    fn default() -> Self {
        Self {
            id: String::new(),
            kind: String::new(),
            value: String::new(),
            enabled: true,
            note: String::new(),
            prefixes: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlocklistOptions {
    /// `"default"` (TCP RST / ICMP Unreachable + DNS REFUSED) or `"drop"` (silent drop).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reject_mode: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entries: Vec<BlocklistEntryOptions>,
    /// Protected IP/CIDR targets (active proxy nodes & configured DNS servers) exempted from
    /// IP/CIDR/ASN/Org block rules at highest priority so users never lock out their own tunnel.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exempt_ips: Vec<String>,
    /// Warm `domain -> [ip, ...]` mappings seeded from persistent disk cache on cold start / update
    /// so `Domain <-> IP` matching works at `T = 0ms` without waiting on remote DNS.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub seed_domain_ips: std::collections::BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteOptions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub geoip: Option<GeoResourceOptions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub geosite: Option<GeoResourceOptions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocklist: Option<BlocklistOptions>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<Rule>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rule_set: Vec<RuleSet>,
    #[serde(rename = "final", default, skip_serializing_if = "String::is_empty")]
    pub final_outbound: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub find_process: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub find_neighbor: bool,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub dhcp_lease_files: Listable<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub auto_detect_interface: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub override_android_vpn: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub default_interface: String,
    #[serde(default)]
    pub default_mark: FwMark,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_domain_resolver: Option<DomainResolveOptions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_network_strategy: Option<NetworkStrategy>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub default_network_type: Listable<InterfaceType>,
    #[serde(default, skip_serializing_if = "Listable::is_empty")]
    pub default_fallback_network_type: Listable<InterfaceType>,
    #[serde(default, skip_serializing_if = "GoDuration::is_zero")]
    pub default_fallback_delay: GoDuration,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub default_http_client: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub ipv6_fallback: bool,
}
