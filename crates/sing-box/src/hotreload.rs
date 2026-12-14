//! Full `h_box_hotreload.go` parity: `HotReloadChanges`, `HotReloadResult`, `check_hot_reload`,
//! `is_tun_changed`, transitive dependency dirty-flag propagation, and cycle-checked topological
//! rebuild ordering.

use std::collections::{BTreeMap, HashMap, HashSet};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sing_box_common::log::LogLevel;
use sing_box_option::constant::TYPE_TUN;
use sing_box_option::dns::{DNSOptions, DNSServerOptions};
use sing_box_option::protocol::{Endpoint, Inbound, Outbound};
use sing_box_option::route::RouteOptions;
use sing_box_option::{ExperimentalOptions, KeepTopOptions, LogOptions, Options};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HotReloadChanges {
    pub created: Vec<String>,
    pub replaced: Vec<String>,
    pub removed: Vec<String>,
}

impl HotReloadChanges {
    pub fn is_empty(&self) -> bool {
        self.created.is_empty() && self.replaced.is_empty() && self.removed.is_empty()
    }

    pub fn summary(&self) -> String {
        format!(
            "{} created, {} replaced, {} removed",
            self.created.len(),
            self.replaced.len(),
            self.removed.len()
        )
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HotReloadResult {
    pub outbounds: HotReloadChanges,
    pub dns_servers: HotReloadChanges,
    pub inbounds: HotReloadChanges,
    pub route_rules: bool,
    pub dns_rules: bool,
    pub route_final: bool,
    pub dns_final: bool,
    pub keep_top: bool,
    pub monitoring_schedule: bool,
    pub log_level: bool,
}

impl HotReloadResult {
    pub fn is_empty(&self) -> bool {
        self.outbounds.is_empty()
            && self.dns_servers.is_empty()
            && self.inbounds.is_empty()
            && !self.route_rules
            && !self.dns_rules
            && !self.route_final
            && !self.dns_final
            && !self.keep_top
            && !self.monitoring_schedule
    }
}

fn without_reloadable_monitoring(exp: Option<&ExperimentalOptions>) -> Option<ExperimentalOptions> {
    let e = exp?;
    let mut rest = e.clone();
    if let Some(ref mut mon) = rest.monitoring {
        mon.keep_top = None;
        mon.interval = Default::default();
        mon.idle_timeout = Default::default();
        mon.measure_jitter = false;
        if *mon == Default::default() {
            rest.monitoring = None;
        }
    }
    if let Some(ref mut cf) = rest.cache_file {
        cf.store_dns = false;
        if *cf == Default::default() {
            rest.cache_file = None;
        }
    }
    if rest == ExperimentalOptions::default() {
        None
    } else {
        Some(rest)
    }
}

pub fn monitoring_schedule_options(options: &Options) -> sing_box_option::MonitoringOptions {
    let Some(m) = options
        .experimental
        .as_ref()
        .and_then(|e| e.monitoring.as_ref())
    else {
        return sing_box_option::MonitoringOptions::default();
    };
    sing_box_option::MonitoringOptions {
        interval: m.interval,
        idle_timeout: m.idle_timeout,
        measure_jitter: m.measure_jitter,
        ..Default::default()
    }
}

pub fn keep_top_options(options: &Options) -> Option<KeepTopOptions> {
    options
        .experimental
        .as_ref()
        .and_then(|e| e.monitoring.as_ref())
        .and_then(|m| m.keep_top.clone())
}

pub fn effective_log_level(log: Option<&LogOptions>) -> Result<LogLevel, String> {
    match log {
        None => Ok(LogLevel::Trace),
        Some(l) if l.level.is_empty() => Ok(LogLevel::Trace),
        Some(l) => LogLevel::parse(&l.level),
    }
}

fn changed_keys<T: Serialize>(old_val: &T, new_val: &T) -> Result<Vec<String>, String> {
    let old_v = serde_json::to_value(old_val).map_err(|e| e.to_string())?;
    let new_v = serde_json::to_value(new_val).map_err(|e| e.to_string())?;
    if old_v == new_v {
        return Ok(Vec::new());
    }
    let old_m = old_v.as_object().cloned().unwrap_or_default();
    let new_m = new_v.as_object().cloned().unwrap_or_default();
    let mut keys = Vec::new();
    for (k, v) in &new_m {
        if old_m.get(k) != Some(v) {
            keys.push(k.clone());
        }
    }
    for k in old_m.keys() {
        if !new_m.contains_key(k) {
            keys.push(k.clone());
        }
    }
    keys.sort();
    keys.dedup();
    Ok(keys)
}

fn changed_value_paths(old_v: Option<&Value>, new_v: Option<&Value>, prefix: &str) -> Vec<String> {
    if old_v == new_v {
        return Vec::new();
    }
    if let (Some(Value::Object(om)), Some(Value::Object(nm))) = (old_v, new_v) {
        let mut paths = Vec::new();
        for (k, nv) in nm {
            paths.extend(changed_value_paths(om.get(k), Some(nv), &format!("{prefix}.{k}")));
        }
        for (k, ov) in om {
            if !nm.contains_key(k) {
                paths.extend(changed_value_paths(Some(ov), None, &format!("{prefix}.{k}")));
            }
        }
        paths.sort();
        paths.dedup();
        return paths;
    }
    vec![prefix.to_string()]
}

/// Validates that `new_options` differs from `old_options` **only** in reloadable fields
/// (`inbounds`, `outbounds`, `endpoints`, `dns.{servers,rules,final}`, `route.{rules,rule_set,final}`,
/// `experimental.monitoring.keep_top`, and `log.level`).
pub fn check_hot_reload(old_options: &Options, new_options: &Options) -> Result<(), String> {
    let mut changed: Vec<String> = Vec::new();

    let strip_top = |o: &Options| -> Options {
        Options {
            raw_message: Vec::new(),
            schema: o.schema.clone(),
            log: LogOptions::without_level(o.log.as_ref()),
            dns: None,
            ntp: o.ntp.clone(),
            certificate: o.certificate.clone(),
            certificate_providers: o.certificate_providers.clone(),
            http_clients: o.http_clients.clone(),
            network_namespaces: o.network_namespaces.clone(),
            endpoints: Vec::new(),
            inbounds: Vec::new(),
            outbounds: Vec::new(),
            route: None,
            services: o.services.clone(),
            experimental: without_reloadable_monitoring(o.experimental.as_ref()),
        }
    };

    let old_rest = strip_top(old_options);
    let new_rest = strip_top(new_options);
    for key in changed_keys(&old_rest, &new_rest)? {
        if key != "experimental" {
            changed.push(key);
        } else {
            let oe = old_rest
                .experimental
                .as_ref()
                .map(|x| serde_json::to_value(x).unwrap_or(Value::Null));
            let ne = new_rest
                .experimental
                .as_ref()
                .map(|x| serde_json::to_value(x).unwrap_or(Value::Null));
            changed.extend(changed_value_paths(oe.as_ref(), ne.as_ref(), "experimental"));
        }
    }

    let mut old_route = old_options.route.clone().unwrap_or_default();
    let mut new_route = new_options.route.clone().unwrap_or_default();
    for r in [&mut old_route, &mut new_route] {
        r.rules.clear();
        r.rule_set.clear();
        r.final_outbound.clear();
        r.blocklist = None;
    }
    for k in changed_keys(&old_route, &new_route)? {
        changed.push(format!("route.{k}"));
    }

    let mut old_dns = old_options.dns.clone().unwrap_or_default();
    let mut new_dns = new_options.dns.clone().unwrap_or_default();
    for d in [&mut old_dns, &mut new_dns] {
        d.servers.clear();
        d.rules.clear();
        d.final_server.clear();
    }
    for k in changed_keys(&old_dns, &new_dns)? {
        changed.push(format!("dns.{k}"));
    }

    if !changed.is_empty() {
        return Err(format!("hot reload cannot change: {}", changed.join(", ")));
    }
    Ok(())
}

/// Reports whether `new_options` differs from `old_options` in its `tun` inbounds.
pub fn is_tun_changed(old_options: &Options, new_options: &Options) -> Result<bool, String> {
    let collect_tuns = |opts: &Options| -> Result<Vec<u8>, String> {
        let mut tuns: Vec<Inbound> = Vec::new();
        for (i, inb) in opts.inbounds.iter().enumerate() {
            if inb.inbound_type == TYPE_TUN {
                let mut copy = inb.clone();
                if copy.tag.is_empty() {
                    copy.tag = i.to_string();
                }
                tuns.push(copy);
            }
        }
        serde_json::to_vec(&tuns).map_err(|e| e.to_string())
    };
    Ok(collect_tuns(old_options)? != collect_tuns(new_options)?)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HotReloadItemKind {
    Outbound,
    Endpoint,
    DnsServer,
    Inbound,
}

#[derive(Debug, Clone)]
pub enum HotReloadPayload {
    Outbound(Outbound),
    Endpoint(Endpoint),
    DnsServer(DNSServerOptions),
    Inbound(Inbound),
}

#[derive(Debug, Clone)]
pub struct HotReloadItem {
    pub kind: HotReloadItemKind,
    pub tag: String,
    pub content: Vec<u8>,
    pub dependencies: Vec<String>,
    pub payload: HotReloadPayload,
}

pub type HotReloadItems = BTreeMap<String, HotReloadItem>;

#[derive(Debug, Clone)]
pub struct HotReloadDiff {
    pub old_items: HotReloadItems,
    pub new_items: HotReloadItems,
    pub order: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct HotReloadPlan {
    pub result: HotReloadResult,
    pub outbounds: HotReloadDiff,
    pub dns_servers: HotReloadDiff,
    pub inbounds: HotReloadDiff,
    pub new_options: Options,
    pub log_level: LogLevel,
}

fn json_walk_dependencies(val: &Value) -> Vec<String> {
    let mut deps = Vec::new();
    fn walk(v: &Value, out: &mut Vec<String>) {
        match v {
            Value::Object(m) => {
                for (k, fv) in m {
                    if k == "detour" {
                        if let Some(s) = fv.as_str() {
                            if !s.is_empty() && !out.iter().any(|x| x == s) {
                                out.push(s.to_string());
                            }
                        }
                    } else {
                        walk(fv, out);
                    }
                }
            }
            Value::Array(arr) => {
                for fv in arr {
                    walk(fv, out);
                }
            }
            _ => {}
        }
    }
    walk(val, &mut deps);
    if let Some(obj) = val.as_object() {
        for list_key in ["outbounds"] {
            if let Some(arr) = obj.get(list_key).and_then(Value::as_array) {
                for item in arr {
                    if let Some(s) = item.as_str() {
                        if !s.is_empty() && !deps.iter().any(|x| x == s) {
                            deps.push(s.to_string());
                        }
                    }
                }
            }
        }
    }
    deps
}

fn json_string_list(obj: &Map<String, Value>, key: &str) -> Vec<String> {
    obj.get(key)
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

fn collect_outbound_items(options: &Options) -> Result<HotReloadItems, String> {
    let mut items = HotReloadItems::new();
    for (i, ob) in options.outbounds.iter().enumerate() {
        let mut tagged = ob.clone();
        if tagged.tag.is_empty() {
            tagged.tag = i.to_string();
        }
        if items.contains_key(&tagged.tag) {
            return Err(format!("duplicate outbound tag: {}", tagged.tag));
        }
        let val = serde_json::to_value(&tagged).map_err(|e| e.to_string())?;
        let content = serde_json::to_vec(&val).map_err(|e| e.to_string())?;
        let dependencies = json_walk_dependencies(&val);
        items.insert(
            tagged.tag.clone(),
            HotReloadItem {
                kind: HotReloadItemKind::Outbound,
                tag: tagged.tag.clone(),
                content,
                dependencies,
                payload: HotReloadPayload::Outbound(tagged),
            },
        );
    }
    for (i, ep) in options.endpoints.iter().enumerate() {
        let mut tagged = ep.clone();
        if tagged.tag.is_empty() {
            tagged.tag = i.to_string();
        }
        if items.contains_key(&tagged.tag) {
            return Err(format!("duplicate endpoint tag: {}", tagged.tag));
        }
        let val = serde_json::to_value(&tagged).map_err(|e| e.to_string())?;
        let content = serde_json::to_vec(&val).map_err(|e| e.to_string())?;
        let dependencies = json_walk_dependencies(&val);
        items.insert(
            tagged.tag.clone(),
            HotReloadItem {
                kind: HotReloadItemKind::Endpoint,
                tag: tagged.tag.clone(),
                content,
                dependencies,
                payload: HotReloadPayload::Endpoint(tagged),
            },
        );
    }
    Ok(items)
}

fn collect_dns_items(options: &Options) -> Result<HotReloadItems, String> {
    let mut items = HotReloadItems::new();
    let Some(ref dns) = options.dns else {
        return Ok(items);
    };
    for (i, srv) in dns.servers.iter().enumerate() {
        let mut tagged = srv.clone();
        if tagged.tag.is_empty() {
            tagged.tag = i.to_string();
        }
        if items.contains_key(&tagged.tag) {
            return Err(format!("duplicate dns tag: {}", tagged.tag));
        }
        let val = serde_json::to_value(&tagged).map_err(|e| e.to_string())?;
        let content = serde_json::to_vec(&val).map_err(|e| e.to_string())?;
        let dependencies = val
            .as_object()
            .map(|m| json_string_list(m, "servers"))
            .unwrap_or_default();
        items.insert(
            tagged.tag.clone(),
            HotReloadItem {
                kind: HotReloadItemKind::DnsServer,
                tag: tagged.tag.clone(),
                content,
                dependencies,
                payload: HotReloadPayload::DnsServer(tagged),
            },
        );
    }
    Ok(items)
}

fn collect_inbound_items(options: &Options) -> Result<HotReloadItems, String> {
    let mut items = HotReloadItems::new();
    for (i, inb) in options.inbounds.iter().enumerate() {
        let mut tagged = inb.clone();
        if tagged.tag.is_empty() {
            tagged.tag = i.to_string();
        }
        if items.contains_key(&tagged.tag) {
            return Err(format!("duplicate inbound tag: {}", tagged.tag));
        }
        let content = serde_json::to_vec(&tagged).map_err(|e| e.to_string())?;
        items.insert(
            tagged.tag.clone(),
            HotReloadItem {
                kind: HotReloadItemKind::Inbound,
                tag: tagged.tag.clone(),
                content,
                dependencies: Vec::new(),
                payload: HotReloadPayload::Inbound(tagged),
            },
        );
    }
    Ok(items)
}

fn hot_reload_order(items: &HotReloadItems, recreate: &HashSet<String>) -> Result<Vec<String>, String> {
    let mut tags: Vec<String> = recreate.iter().cloned().collect();
    tags.sort();
    let mut state: HashMap<String, u8> = HashMap::new();
    let mut order = Vec::with_capacity(tags.len());

    fn visit(
        tag: &str,
        items: &HotReloadItems,
        recreate: &HashSet<String>,
        state: &mut HashMap<String, u8>,
        order: &mut Vec<String>,
    ) -> Result<(), String> {
        match state.get(tag).copied().unwrap_or(0) {
            1 => return Err(format!("dependency cycle at {tag}")),
            2 => return Ok(()),
            _ => {}
        }
        state.insert(tag.to_string(), 1);
        if let Some(item) = items.get(tag) {
            for dep in &item.dependencies {
                if recreate.contains(dep) {
                    visit(dep, items, recreate, state, order)?;
                }
            }
        }
        state.insert(tag.to_string(), 2);
        order.push(tag.to_string());
        Ok(())
    }

    for tag in &tags {
        visit(tag, items, recreate, &mut state, &mut order)?;
    }
    Ok(order)
}

fn diff_items(
    old_items: HotReloadItems,
    new_items: HotReloadItems,
    changes: &mut HotReloadChanges,
) -> Result<HotReloadDiff, String> {
    let mut recreate: HashSet<String> = HashSet::new();
    let mut dirty: HashSet<String> = HashSet::new();

    for (tag, item) in &new_items {
        match old_items.get(tag) {
            None => {
                changes.created.push(tag.clone());
                recreate.insert(tag.clone());
                dirty.insert(tag.clone());
            }
            Some(old) if old.kind != item.kind || old.content != item.content => {
                changes.replaced.push(tag.clone());
                recreate.insert(tag.clone());
                dirty.insert(tag.clone());
            }
            Some(_) => {}
        }
    }

    for tag in old_items.keys() {
        if !new_items.contains_key(tag) {
            changes.removed.push(tag.clone());
            dirty.insert(tag.clone());
        }
    }

    // Transitive dirty-flag propagation across `detour` / `outbounds` / `servers`
    loop {
        let mut progressed = false;
        for (tag, item) in &new_items {
            if recreate.contains(tag) {
                continue;
            }
            if item.dependencies.iter().any(|d| dirty.contains(d)) {
                recreate.insert(tag.clone());
                dirty.insert(tag.clone());
                changes.replaced.push(tag.clone());
                progressed = true;
            }
        }
        if !progressed {
            break;
        }
    }

    changes.created.sort();
    changes.replaced.sort();
    changes.removed.sort();
    let order = hot_reload_order(&new_items, &recreate)?;
    Ok(HotReloadDiff {
        old_items,
        new_items,
        order,
    })
}

fn content_changed<T: Serialize>(a: &T, b: &T) -> Result<bool, String> {
    Ok(serde_json::to_vec(a).map_err(|e| e.to_string())?
        != serde_json::to_vec(b).map_err(|e| e.to_string())?)
}

pub fn plan_hot_reload(old_options: &Options, new_options: &Options) -> Result<HotReloadPlan, String> {
    check_hot_reload(old_options, new_options)?;
    let mut result = HotReloadResult::default();

    let outbounds = diff_items(
        collect_outbound_items(old_options)?,
        collect_outbound_items(new_options)?,
        &mut result.outbounds,
    )?;
    let dns_servers = diff_items(
        collect_dns_items(old_options)?,
        collect_dns_items(new_options)?,
        &mut result.dns_servers,
    )?;
    let inbounds = diff_items(
        collect_inbound_items(old_options)?,
        collect_inbound_items(new_options)?,
        &mut result.inbounds,
    )?;

    let default_route = RouteOptions::default();
    let old_route = old_options.route.as_ref().unwrap_or(&default_route);
    let new_route = new_options.route.as_ref().unwrap_or(&default_route);
    let rulesets_changed = content_changed(&old_route.rule_set, &new_route.rule_set)?;
    let rules_changed = content_changed(&old_route.rules, &new_route.rules)?;
    let blocklist_changed = content_changed(&old_route.blocklist, &new_route.blocklist)?;
    result.route_rules = rulesets_changed || rules_changed || blocklist_changed;
    result.route_final = old_route.final_outbound != new_route.final_outbound;

    let default_dns = DNSOptions::default();
    let old_dns = old_options.dns.as_ref().unwrap_or(&default_dns);
    let new_dns = new_options.dns.as_ref().unwrap_or(&default_dns);
    let dns_rules_changed = content_changed(&old_dns.rules, &new_dns.rules)?;
    result.dns_rules = dns_rules_changed || (rulesets_changed && !new_dns.rules.is_empty());
    result.dns_final = old_dns.final_server != new_dns.final_server;

    result.keep_top = content_changed(&keep_top_options(old_options), &keep_top_options(new_options))?;
    result.monitoring_schedule = content_changed(
        &monitoring_schedule_options(old_options),
        &monitoring_schedule_options(new_options),
    )?;

    let old_level = effective_log_level(old_options.log.as_ref())?;
    let log_level = effective_log_level(new_options.log.as_ref())?;
    result.log_level = log_level != old_level;

    Ok(HotReloadPlan {
        result,
        outbounds,
        dns_servers,
        inbounds,
        new_options: new_options.clone(),
        log_level,
    })
}
