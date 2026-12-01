//! Group outbounds (`selector`, `urltest`, `balancer`, `fallback`) and Hiddify graceful/lazy
//! wrappers (`HInvalidOutbound`, `HInvalidEndpoint`, `HLazyOutbound`, `HLazyEndpoint`).

use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use parking_lot::{Mutex, RwLock};
use rand::Rng;
use sing::{ArcPacketConn, AsyncPacketConn, AsyncStream, BoxStream, CancelToken, Dialer, PacketBuf, Socksaddr};
use sing_box_common::adapter::{
    Endpoint, InboundContext, Lifecycle, Outbound, OutboundGroup, OutboundManager, ProxyStatus,
    StartStage,
};
use sing_box_common::monitoring::{DEFAULT_URLTEST_URL, MonitoringHub};
use sing_box_option::constant::{
    TYPE_BALANCER, TYPE_FALLBACK, TYPE_HINVALID_CONFIG, TYPE_HLAZY, TYPE_SELECTOR, TYPE_URLTEST,
};
use sing_box_option::protocol::{
    BalancerOutboundOptions, FallbackOutboundOptions, HInvalidOptions, SelectorOutboundOptions,
    URLTestOutboundOptions,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Mutex as AsyncMutex;

use crate::context::ProtocolContext;

fn default_group_networks() -> Vec<String> {
    vec!["tcp".to_string(), "udp".to_string()]
}

// ============================================================================
// Interruptible Connection Group (`interrupt_exist_connections` support)
// ============================================================================

struct InterruptGroup {
    token: Mutex<CancelToken>,
}

impl InterruptGroup {
    fn new() -> Self {
        Self {
            token: Mutex::new(CancelToken::new()),
        }
    }

    fn child_token(&self) -> CancelToken {
        self.token.lock().child()
    }

    fn interrupt_all(&self, external_only: bool, is_external_switch: bool) {
        if external_only && !is_external_switch {
            return;
        }
        let mut guard = self.token.lock();
        let old = std::mem::replace(&mut *guard, CancelToken::new());
        old.cancel();
    }
}

struct InterruptibleStream {
    inner: BoxStream,
    token: CancelToken,
}

impl AsyncRead for InterruptibleStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.token.is_cancelled() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "connection interrupted by group switch",
            )));
        }
        Pin::new(&mut *self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for InterruptibleStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.token.is_cancelled() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "connection interrupted by group switch",
            )));
        }
        Pin::new(&mut *self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

impl AsyncStream for InterruptibleStream {}

struct InterruptiblePacketConn {
    inner: ArcPacketConn,
    token: CancelToken,
}

#[async_trait]
impl AsyncPacketConn for InterruptiblePacketConn {
    async fn read_packet(&self, buf: &mut PacketBuf) -> io::Result<Socksaddr> {
        tokio::select! {
            _ = self.token.cancelled() => Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "packet connection interrupted by group switch",
            )),
            r = self.inner.read_packet(buf) => r,
        }
    }

    async fn write_packet(&self, packet: PacketBuf, destination: &Socksaddr) -> io::Result<()> {
        if self.token.is_cancelled() {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "packet connection interrupted by group switch",
            ));
        }
        self.inner.write_packet(packet, destination).await
    }

    fn local_addr(&self) -> io::Result<Socksaddr> {
        self.inner.local_addr()
    }
}

fn maybe_wrap_stream(
    stream: BoxStream,
    interrupt: bool,
    group: &InterruptGroup,
) -> BoxStream {
    if interrupt {
        Box::new(InterruptibleStream {
            inner: stream,
            token: group.child_token(),
        })
    } else {
        stream
    }
}

fn maybe_wrap_packet(
    conn: ArcPacketConn,
    interrupt: bool,
    group: &InterruptGroup,
) -> ArcPacketConn {
    if interrupt {
        Arc::new(InterruptiblePacketConn {
            inner: conn,
            token: group.child_token(),
        })
    } else {
        conn
    }
}

fn lookup_member(mgr: &Arc<dyn OutboundManager>, tag: &str) -> io::Result<Arc<dyn Outbound>> {
    mgr.outbound(tag).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("group member outbound not found: {tag}"),
        )
    })
}

// ============================================================================
// 1. SelectorOutbound (`selector`)
// ============================================================================

pub struct SelectorOutbound {
    tag: String,
    networks: Vec<String>,
    members: Vec<String>,
    selected: RwLock<String>,
    interrupt_exist: bool,
    interrupt_external: AtomicBool,
    interrupt_group: InterruptGroup,
    outbound_manager: Arc<dyn OutboundManager>,
    monitoring: Arc<MonitoringHub>,
}

impl SelectorOutbound {
    pub fn from_options(
        tag: String,
        opts: &SelectorOutboundOptions,
        ctx: &ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        if opts.outbounds.is_empty() {
            return Err(format!("selector [{tag}]: missing outbounds"));
        }
        let initial = if !opts.default.is_empty() && opts.outbounds.contains(&opts.default) {
            opts.default.clone()
        } else {
            opts.outbounds[0].clone()
        };
        ctx.monitoring
            .keep_top()
            .pin_selector_choice(initial.clone());
        Ok(Arc::new(Self {
            tag,
            networks: default_group_networks(),
            members: opts.outbounds.clone(),
            selected: RwLock::new(initial),
            interrupt_exist: opts.interrupt_exist_connections,
            interrupt_external: AtomicBool::new(false),
            interrupt_group: InterruptGroup::new(),
            outbound_manager: Arc::clone(&ctx.outbound_manager),
            monitoring: Arc::clone(&ctx.monitoring),
        }))
    }

    fn current_outbound(&self) -> io::Result<Arc<dyn Outbound>> {
        let sel = self.selected.read().clone();
        lookup_member(&self.outbound_manager, &sel)
    }

    fn should_interrupt(&self) -> bool {
        self.interrupt_exist || self.interrupt_external.load(Ordering::Acquire)
    }
}

#[async_trait]
impl Dialer for SelectorOutbound {
    async fn dial_stream(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        let out = self.current_outbound()?;
        let s = out.dial_stream(cancel, destination).await?;
        Ok(maybe_wrap_stream(
            s,
            self.should_interrupt(),
            &self.interrupt_group,
        ))
    }

    async fn listen_packet(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        let out = self.current_outbound()?;
        let p = out.listen_packet(cancel, destination).await?;
        Ok(maybe_wrap_packet(
            p,
            self.should_interrupt(),
            &self.interrupt_group,
        ))
    }
}

#[async_trait]
impl Lifecycle for SelectorOutbound {
    async fn start_stage(&self, stage: StartStage, _cancel: &CancelToken) -> io::Result<()> {
        if stage == StartStage::Initialize {
            for m in &self.members {
                if self.outbound_manager.outbound(m).is_none() {
                    return Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        format!("selector [{}]: outbound not found: {m}", self.tag),
                    ));
                }
            }
        }
        Ok(())
    }
}

#[async_trait]
impl Outbound for SelectorOutbound {
    fn outbound_type(&self) -> &str {
        TYPE_SELECTOR
    }

    fn tag(&self) -> &str {
        &self.tag
    }

    fn networks(&self) -> &[String] {
        &self.networks
    }

    fn dependencies(&self) -> &[String] {
        &self.members
    }

    fn status(&self) -> ProxyStatus {
        self.current_outbound()
            .map(|o| o.status())
            .unwrap_or(ProxyStatus::Failed)
    }

    fn status_error(&self) -> Option<String> {
        self.current_outbound().ok().and_then(|o| o.status_error())
    }

    async fn dial_with_context(
        &self,
        cancel: &CancelToken,
        ctx: &InboundContext,
    ) -> io::Result<BoxStream> {
        let out = self.current_outbound()?;
        let s = out.dial_with_context(cancel, ctx).await?;
        Ok(maybe_wrap_stream(
            s,
            self.should_interrupt(),
            &self.interrupt_group,
        ))
    }

    async fn listen_packet_with_context(
        &self,
        cancel: &CancelToken,
        ctx: &InboundContext,
    ) -> io::Result<ArcPacketConn> {
        let out = self.current_outbound()?;
        let p = out.listen_packet_with_context(cancel, ctx).await?;
        Ok(maybe_wrap_packet(
            p,
            self.should_interrupt(),
            &self.interrupt_group,
        ))
    }

    fn as_group(&self) -> Option<&dyn OutboundGroup> {
        Some(self)
    }
}

impl OutboundGroup for SelectorOutbound {
    fn now_selected(&self) -> String {
        self.selected.read().clone()
    }

    fn all_members(&self) -> Vec<String> {
        self.members.clone()
    }

    fn select_outbound(&self, tag: &str) -> bool {
        if !self.members.iter().any(|m| m == tag) {
            return false;
        }
        let changed = {
            let mut sel = self.selected.write();
            if sel.as_str() == tag {
                false
            } else {
                *sel = tag.to_string();
                true
            }
        };
        self.monitoring
            .keep_top()
            .pin_selector_choice(tag.to_string());
        if changed && self.should_interrupt() {
            self.interrupt_group.interrupt_all(false, true);
        }
        true
    }

    fn set_interrupt_external(&self, interrupt: bool) {
        self.interrupt_external.store(interrupt, Ordering::Release);
    }
}

// ============================================================================
// 2. UrlTestOutbound (`urltest`)
// ============================================================================

pub struct UrlTestOutbound {
    tag: String,
    networks: Vec<String>,
    members: Vec<String>,
    urls: Vec<String>,
    failover_mode: bool,
    interval: Duration,
    tolerance: u16,
    idle_timeout: Duration,
    interrupt_exist: bool,
    interrupt_external: AtomicBool,
    interrupt_group: InterruptGroup,
    selected: RwLock<String>,
    last_active: Mutex<Instant>,
    cancel: Mutex<CancelToken>,
    outbound_manager: Arc<dyn OutboundManager>,
    monitoring: Arc<MonitoringHub>,
}

impl UrlTestOutbound {
    pub fn from_options(
        tag: String,
        opts: &URLTestOutboundOptions,
        ctx: &ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        if opts.outbounds.is_empty() {
            return Err(format!("urltest [{tag}]: missing outbounds"));
        }
        let mut urls = opts.urls.clone();
        if !opts.url.is_empty() && !urls.contains(&opts.url) {
            urls.insert(0, opts.url.clone());
        }
        if urls.is_empty() {
            urls.push(DEFAULT_URLTEST_URL.to_string());
        }
        let tolerance = if opts.tolerance == 0 {
            50
        } else {
            opts.tolerance
        };
        let interval = opts
            .interval
            .as_duration()
            .unwrap_or(Duration::from_secs(180));
        let idle_timeout = opts
            .idle_timeout
            .as_duration()
            .unwrap_or(Duration::from_secs(1800));
        let failover_mode = opts.mode.eq_ignore_ascii_case("failover");
        let initial = opts.outbounds[0].clone();

        Ok(Arc::new(Self {
            tag,
            networks: default_group_networks(),
            members: opts.outbounds.clone(),
            urls,
            failover_mode,
            interval,
            tolerance,
            idle_timeout,
            interrupt_exist: opts.interrupt_exist_connections,
            interrupt_external: AtomicBool::new(false),
            interrupt_group: InterruptGroup::new(),
            selected: RwLock::new(initial),
            last_active: Mutex::new(Instant::now()),
            cancel: Mutex::new(CancelToken::new()),
            outbound_manager: Arc::clone(&ctx.outbound_manager),
            monitoring: Arc::clone(&ctx.monitoring),
        }))
    }

    fn touch(&self) {
        *self.last_active.lock() = Instant::now();
    }

    pub async fn probe_once(&self, cancel: &CancelToken) {
        let probe_url = self.urls.first().map(String::as_str);
        for member_tag in &self.members {
            let Some(out) = self.outbound_manager.outbound(member_tag) else {
                continue;
            };
            if out.outbound_type() == TYPE_HINVALID_CONFIG {
                continue;
            }
            let _ = self
                .monitoring
                .url_test_outbound(cancel, &out, probe_url)
                .await;
        }
        self.recompute_best();
    }

    pub fn recompute_best(&self) {
        let current = self.selected.read().clone();
        let next = if self.failover_mode {
            // H: `mode: failover` keeps the current healthy member, or falls back in config order
            let current_healthy = self
                .monitoring
                .history(&current)
                .is_some_and(|h| h.delay_ms > 0 && h.error.is_none());
            if current_healthy {
                current.clone()
            } else {
                self.members
                    .iter()
                    .find(|m| {
                        self.monitoring
                            .history(m)
                            .is_some_and(|h| h.delay_ms > 0 && h.error.is_none())
                    })
                    .cloned()
                    .unwrap_or_else(|| current.clone())
            }
        } else {
            let mut best_tag: Option<String> = None;
            let mut best_delay = u16::MAX;
            for m in &self.members {
                if let Some(h) = self.monitoring.history(m) {
                    if h.delay_ms > 0 && h.error.is_none() && h.delay_ms < best_delay {
                        best_delay = h.delay_ms;
                        best_tag = Some(m.clone());
                    }
                }
            }
            if let Some(bt) = best_tag {
                let cur_delay = self
                    .monitoring
                    .history(&current)
                    .filter(|h| h.delay_ms > 0 && h.error.is_none())
                    .map(|h| h.delay_ms);
                match cur_delay {
                    Some(cd) if cd <= best_delay.saturating_add(self.tolerance) => current.clone(),
                    _ => bt,
                }
            } else {
                current.clone()
            }
        };

        if next != current {
            *self.selected.write() = next;
            if self.interrupt_exist {
                self.interrupt_group.interrupt_all(false, false);
            }
        }
    }

    fn current_outbound(&self) -> io::Result<Arc<dyn Outbound>> {
        self.touch();
        self.recompute_best();
        let sel = self.selected.read().clone();
        lookup_member(&self.outbound_manager, &sel)
    }

    fn should_interrupt(&self) -> bool {
        self.interrupt_exist || self.interrupt_external.load(Ordering::Acquire)
    }
}

#[async_trait]
impl Dialer for UrlTestOutbound {
    async fn dial_stream(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        let out = self.current_outbound()?;
        let s = out.dial_stream(cancel, destination).await?;
        Ok(maybe_wrap_stream(
            s,
            self.should_interrupt(),
            &self.interrupt_group,
        ))
    }

    async fn listen_packet(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        let out = self.current_outbound()?;
        let p = out.listen_packet(cancel, destination).await?;
        Ok(maybe_wrap_packet(
            p,
            self.should_interrupt(),
            &self.interrupt_group,
        ))
    }
}

#[async_trait]
impl Lifecycle for UrlTestOutbound {
    async fn start_stage(&self, stage: StartStage, _cancel: &CancelToken) -> io::Result<()> {
        if stage == StartStage::Initialize {
            for m in &self.members {
                if self.outbound_manager.outbound(m).is_none() {
                    return Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        format!("urltest [{}]: outbound not found: {m}", self.tag),
                    ));
                }
            }
        } else if stage == StartStage::PostStart {
            let tok = CancelToken::new();
            *self.cancel.lock() = tok.clone();
            let interval = self.interval;
            let idle_timeout = self.idle_timeout;
            let members = self.members.clone();
            let urls = self.urls.clone();
            let mgr = Arc::clone(&self.outbound_manager);
            let mon = Arc::clone(&self.monitoring);
            tokio::spawn(async move {
                let start_active = Instant::now();
                loop {
                    tokio::select! {
                        _ = tok.cancelled() => break,
                        _ = tokio::time::sleep(interval) => {}
                    }
                    if start_active.elapsed() > idle_timeout * 64 {
                        break;
                    }
                    let probe_url = urls.first().map(String::as_str);
                    for m in &members {
                        if let Some(out) = mgr.outbound(m) {
                            if out.outbound_type() != TYPE_HINVALID_CONFIG {
                                let _ = mon.url_test_outbound(&tok, &out, probe_url).await;
                            }
                        }
                    }
                }
            });
        }
        Ok(())
    }

    async fn close(&self) -> io::Result<()> {
        self.cancel.lock().cancel();
        Ok(())
    }
}

#[async_trait]
impl Outbound for UrlTestOutbound {
    fn outbound_type(&self) -> &str {
        TYPE_URLTEST
    }

    fn tag(&self) -> &str {
        &self.tag
    }

    fn networks(&self) -> &[String] {
        &self.networks
    }

    fn dependencies(&self) -> &[String] {
        &self.members
    }

    async fn dial_with_context(
        &self,
        cancel: &CancelToken,
        ctx: &InboundContext,
    ) -> io::Result<BoxStream> {
        let out = self.current_outbound()?;
        let s = out.dial_with_context(cancel, ctx).await?;
        Ok(maybe_wrap_stream(
            s,
            self.should_interrupt(),
            &self.interrupt_group,
        ))
    }

    async fn listen_packet_with_context(
        &self,
        cancel: &CancelToken,
        ctx: &InboundContext,
    ) -> io::Result<ArcPacketConn> {
        let out = self.current_outbound()?;
        let p = out.listen_packet_with_context(cancel, ctx).await?;
        Ok(maybe_wrap_packet(
            p,
            self.should_interrupt(),
            &self.interrupt_group,
        ))
    }

    fn as_group(&self) -> Option<&dyn OutboundGroup> {
        Some(self)
    }
}

impl OutboundGroup for UrlTestOutbound {
    fn now_selected(&self) -> String {
        self.recompute_best();
        self.selected.read().clone()
    }

    fn all_members(&self) -> Vec<String> {
        self.members.clone()
    }

    fn set_interrupt_external(&self, interrupt: bool) {
        self.interrupt_external.store(interrupt, Ordering::Release);
    }
}

// ============================================================================
// 3. BalancerOutbound (`balancer`)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BalancerStrategy {
    LowestDelay,
    Random,
    RoundRobin,
    ConsistentHashing,
    StickySessions,
}

impl BalancerStrategy {
    fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "random" => Self::Random,
            "round-robin" | "round_robin" | "rr" => Self::RoundRobin,
            "consistent-hashing" | "consistent_hashing" | "hash" => Self::ConsistentHashing,
            "sticky-sessions" | "sticky_sessions" | "sticky" => Self::StickySessions,
            _ => Self::LowestDelay,
        }
    }
}

pub struct BalancerOutbound {
    tag: String,
    networks: Vec<String>,
    members: Vec<String>,
    strategy: BalancerStrategy,
    tolerance: u16,
    tolerance_ratio: f64,
    delay_acceptable_ratio: f64,
    ttl: Duration,
    max_retry: usize,
    pool_size: usize,
    sticky_fields: Vec<String>,
    rr_cursor: AtomicUsize,
    sticky_map: Mutex<HashMap<u64, (String, Instant)>>,
    last_picked: RwLock<String>,
    outbound_manager: Arc<dyn OutboundManager>,
    monitoring: Arc<MonitoringHub>,
}

impl BalancerOutbound {
    pub fn from_options(
        tag: String,
        opts: &BalancerOutboundOptions,
        ctx: &ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        if opts.outbounds.is_empty() {
            return Err(format!("balancer [{tag}]: missing outbounds"));
        }
        let strategy = BalancerStrategy::parse(&opts.strategy);
        let ttl = opts.ttl.as_duration().unwrap_or(Duration::from_secs(600));
        let max_retry = if opts.max_retry <= 0 {
            2
        } else {
            opts.max_retry as usize
        };
        let pool_size = if opts.pool <= 0 {
            opts.outbounds.len()
        } else {
            (opts.pool as usize).min(opts.outbounds.len())
        };
        let initial = opts.outbounds[0].clone();

        Ok(Arc::new(Self {
            tag,
            networks: default_group_networks(),
            members: opts.outbounds.clone(),
            strategy,
            tolerance: opts.tolerance,
            tolerance_ratio: opts.tolerance_ratio,
            delay_acceptable_ratio: opts.delay_acceptable_ratio,
            ttl,
            max_retry,
            pool_size,
            sticky_fields: opts.sticky_hash.to_vec(),
            rr_cursor: AtomicUsize::new(0),
            sticky_map: Mutex::new(HashMap::new()),
            last_picked: RwLock::new(initial),
            outbound_manager: Arc::clone(&ctx.outbound_manager),
            monitoring: Arc::clone(&ctx.monitoring),
        }))
    }

    fn candidate_pool(&self) -> Vec<String> {
        let mut measured: Vec<(String, u16)> = Vec::new();
        let mut unmeasured: Vec<String> = Vec::new();
        for m in &self.members {
            let Some(out) = self.outbound_manager.outbound(m) else {
                continue;
            };
            if out.outbound_type() == TYPE_HINVALID_CONFIG {
                continue;
            }
            match self.monitoring.history(m) {
                Some(h) if h.delay_ms > 0 && h.error.is_none() => {
                    measured.push((m.clone(), h.delay_ms));
                }
                Some(h) if h.error.is_some() => {}
                _ => unmeasured.push(m.clone()),
            }
        }
        if measured.is_empty() {
            if !unmeasured.is_empty() {
                return unmeasured;
            }
            return self.members.clone();
        }
        measured.sort_by_key(|(_, d)| *d);
        let best = measured[0].1;
        let ratio = if self.tolerance_ratio > 0.0 {
            self.tolerance_ratio
        } else if self.delay_acceptable_ratio > 0.0 {
            self.delay_acceptable_ratio
        } else {
            1.0
        };
        let max_allowed = ((best as f64 * ratio.max(1.0)) as u16).saturating_add(self.tolerance.max(25));
        let mut pool: Vec<String> = measured
            .into_iter()
            .filter(|(_, d)| *d <= max_allowed)
            .take(self.pool_size.max(1))
            .map(|(t, _)| t)
            .collect();
        if pool.is_empty() {
            pool.push(self.members[0].clone());
        }
        pool
    }

    fn hash_ctx(&self, ctx: Option<&InboundContext>, dest: &Socksaddr) -> u64 {
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        if let Some(c) = ctx {
            if self.sticky_fields.is_empty() {
                c.source.ip().hash(&mut hasher);
                c.effective_domain().hash(&mut hasher);
                dest.host_str().hash(&mut hasher);
            } else {
                for f in &self.sticky_fields {
                    match f.as_str() {
                        "inbound" => c.inbound.hash(&mut hasher),
                        "source" | "src_ip" => c.source.ip().hash(&mut hasher),
                        "destination" | "dst" => dest.to_string().hash(&mut hasher),
                        "domain" => c.effective_domain().hash(&mut hasher),
                        "user" => c.user.hash(&mut hasher),
                        "process" => {
                            if let Some(ref p) = c.process_info {
                                p.process_name.hash(&mut hasher);
                            }
                        }
                        _ => f.hash(&mut hasher),
                    }
                }
            }
        } else {
            dest.to_string().hash(&mut hasher);
        }
        hasher.finish()
    }

    fn pick_ordered(&self, ctx: Option<&InboundContext>, dest: &Socksaddr) -> Vec<String> {
        let pool = self.candidate_pool();
        if pool.is_empty() {
            return self.members.clone();
        }
        let primary_idx = match self.strategy {
            BalancerStrategy::LowestDelay => 0,
            BalancerStrategy::Random => rand::thread_rng().gen_range(0..pool.len()),
            BalancerStrategy::RoundRobin => {
                self.rr_cursor.fetch_add(1, Ordering::Relaxed) % pool.len()
            }
            BalancerStrategy::ConsistentHashing => {
                (self.hash_ctx(ctx, dest) as usize) % pool.len()
            }
            BalancerStrategy::StickySessions => {
                let key = self.hash_ctx(ctx, dest);
                let now = Instant::now();
                let mut map = self.sticky_map.lock();
                map.retain(|_, (_, exp)| *exp > now);
                if let Some((saved, exp)) = map.get_mut(&key) {
                    if let Some(pos) = pool.iter().position(|t| t == saved) {
                        *exp = now + self.ttl;
                        pos
                    } else {
                        let idx = (key as usize) % pool.len();
                        map.insert(key, (pool[idx].clone(), now + self.ttl));
                        idx
                    }
                } else {
                    let idx = (key as usize) % pool.len();
                    map.insert(key, (pool[idx].clone(), now + self.ttl));
                    idx
                }
            }
        };

        let mut ordered = Vec::with_capacity(pool.len());
        ordered.push(pool[primary_idx].clone());
        for (i, item) in pool.iter().enumerate() {
            if i != primary_idx {
                ordered.push(item.clone());
            }
        }
        *self.last_picked.write() = ordered[0].clone();
        ordered
    }
}

#[async_trait]
impl Dialer for BalancerOutbound {
    async fn dial_stream(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        let ordered = self.pick_ordered(None, destination);
        let mut last_err = None;
        for tag in ordered.into_iter().take(self.max_retry.max(1)) {
            let out = lookup_member(&self.outbound_manager, &tag)?;
            match out.dial_stream(cancel, destination).await {
                Ok(s) => {
                    *self.last_picked.write() = tag;
                    return Ok(s);
                }
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or_else(|| io::Error::other("balancer: no healthy candidates")))
    }

    async fn listen_packet(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        let ordered = self.pick_ordered(None, destination);
        let mut last_err = None;
        for tag in ordered.into_iter().take(self.max_retry.max(1)) {
            let out = lookup_member(&self.outbound_manager, &tag)?;
            match out.listen_packet(cancel, destination).await {
                Ok(p) => {
                    *self.last_picked.write() = tag;
                    return Ok(p);
                }
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or_else(|| io::Error::other("balancer: no healthy candidates")))
    }
}

#[async_trait]
impl Lifecycle for BalancerOutbound {
    async fn start_stage(&self, stage: StartStage, _cancel: &CancelToken) -> io::Result<()> {
        if stage == StartStage::Initialize {
            for m in &self.members {
                if self.outbound_manager.outbound(m).is_none() {
                    return Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        format!("balancer [{}]: outbound not found: {m}", self.tag),
                    ));
                }
            }
        }
        Ok(())
    }
}

#[async_trait]
impl Outbound for BalancerOutbound {
    fn outbound_type(&self) -> &str {
        TYPE_BALANCER
    }

    fn tag(&self) -> &str {
        &self.tag
    }

    fn networks(&self) -> &[String] {
        &self.networks
    }

    fn dependencies(&self) -> &[String] {
        &self.members
    }

    async fn dial_with_context(
        &self,
        cancel: &CancelToken,
        ctx: &InboundContext,
    ) -> io::Result<BoxStream> {
        let ordered = self.pick_ordered(Some(ctx), &ctx.destination);
        let mut last_err = None;
        for tag in ordered.into_iter().take(self.max_retry.max(1)) {
            let out = lookup_member(&self.outbound_manager, &tag)?;
            match out.dial_with_context(cancel, ctx).await {
                Ok(s) => {
                    *self.last_picked.write() = tag;
                    return Ok(s);
                }
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or_else(|| io::Error::other("balancer: no healthy candidates")))
    }

    async fn listen_packet_with_context(
        &self,
        cancel: &CancelToken,
        ctx: &InboundContext,
    ) -> io::Result<ArcPacketConn> {
        let ordered = self.pick_ordered(Some(ctx), &ctx.destination);
        let mut last_err = None;
        for tag in ordered.into_iter().take(self.max_retry.max(1)) {
            let out = lookup_member(&self.outbound_manager, &tag)?;
            match out.listen_packet_with_context(cancel, ctx).await {
                Ok(p) => {
                    *self.last_picked.write() = tag;
                    return Ok(p);
                }
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or_else(|| io::Error::other("balancer: no healthy candidates")))
    }

    fn as_group(&self) -> Option<&dyn OutboundGroup> {
        Some(self)
    }
}

impl OutboundGroup for BalancerOutbound {
    fn now_selected(&self) -> String {
        self.last_picked.read().clone()
    }

    fn all_members(&self) -> Vec<String> {
        self.members.clone()
    }
}

// ============================================================================
// 4. FallbackOutbound (`fallback`)
// ============================================================================

pub struct FallbackOutbound {
    tag: String,
    networks: Vec<String>,
    members: Vec<String>,
    blacklist_timeout: Duration,
    blacklist: Mutex<HashMap<String, Instant>>,
    active: RwLock<String>,
    outbound_manager: Arc<dyn OutboundManager>,
}

impl FallbackOutbound {
    pub fn from_options(
        tag: String,
        opts: &FallbackOutboundOptions,
        ctx: &ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        if opts.outbounds.is_empty() {
            return Err(format!("fallback [{tag}]: missing outbounds"));
        }
        let blacklist_timeout = opts
            .blacklist_timeout
            .as_duration()
            .unwrap_or(Duration::from_secs(60));
        let initial = opts.outbounds[0].clone();
        Ok(Arc::new(Self {
            tag,
            networks: default_group_networks(),
            members: opts.outbounds.clone(),
            blacklist_timeout,
            blacklist: Mutex::new(HashMap::new()),
            active: RwLock::new(initial),
            outbound_manager: Arc::clone(&ctx.outbound_manager),
        }))
    }

    fn ordered_candidates(&self) -> Vec<String> {
        let now = Instant::now();
        let mut bl = self.blacklist.lock();
        bl.retain(|_, until| *until > now);
        let mut healthy = Vec::with_capacity(self.members.len());
        let mut cooling = Vec::new();
        for m in &self.members {
            if bl.contains_key(m) {
                cooling.push(m.clone());
            } else {
                healthy.push(m.clone());
            }
        }
        healthy.extend(cooling);
        healthy
    }

    fn mark_failed(&self, tag: &str) {
        self.blacklist
            .lock()
            .insert(tag.to_string(), Instant::now() + self.blacklist_timeout);
    }
}

#[async_trait]
impl Dialer for FallbackOutbound {
    async fn dial_stream(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        let mut last_err = None;
        for m in self.ordered_candidates() {
            let out = lookup_member(&self.outbound_manager, &m)?;
            match out.dial_stream(cancel, destination).await {
                Ok(s) => {
                    *self.active.write() = m;
                    return Ok(s);
                }
                Err(e) => {
                    self.mark_failed(&m);
                    last_err = Some(e);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| io::Error::other("fallback: all members failed")))
    }

    async fn listen_packet(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        let mut last_err = None;
        for m in self.ordered_candidates() {
            let out = lookup_member(&self.outbound_manager, &m)?;
            match out.listen_packet(cancel, destination).await {
                Ok(p) => {
                    *self.active.write() = m;
                    return Ok(p);
                }
                Err(e) => {
                    self.mark_failed(&m);
                    last_err = Some(e);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| io::Error::other("fallback: all members failed")))
    }
}

#[async_trait]
impl Lifecycle for FallbackOutbound {
    async fn start_stage(&self, stage: StartStage, _cancel: &CancelToken) -> io::Result<()> {
        if stage == StartStage::Initialize {
            for m in &self.members {
                if self.outbound_manager.outbound(m).is_none() {
                    return Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        format!("fallback [{}]: outbound not found: {m}", self.tag),
                    ));
                }
            }
        }
        Ok(())
    }
}

#[async_trait]
impl Outbound for FallbackOutbound {
    fn outbound_type(&self) -> &str {
        TYPE_FALLBACK
    }

    fn tag(&self) -> &str {
        &self.tag
    }

    fn networks(&self) -> &[String] {
        &self.networks
    }

    fn dependencies(&self) -> &[String] {
        &self.members
    }

    fn as_group(&self) -> Option<&dyn OutboundGroup> {
        Some(self)
    }
}

impl OutboundGroup for FallbackOutbound {
    fn now_selected(&self) -> String {
        self.active.read().clone()
    }

    fn all_members(&self) -> Vec<String> {
        self.members.clone()
    }
}

// ============================================================================
// 5. HInvalidOutbound & HInvalidEndpoint (`hinvalid`)
// ============================================================================

pub struct HInvalidOutbound {
    tag: String,
    networks: Vec<String>,
    message: String,
}

impl HInvalidOutbound {
    pub fn new(tag: String, opts: &HInvalidOptions) -> Arc<Self> {
        let orig = if opts.original_type.is_empty() {
            "unknown"
        } else {
            &opts.original_type
        };
        let message = format!(
            "proxy [{tag}] ({orig}) has an invalid configuration: {}",
            opts.err
        );
        Arc::new(Self {
            tag,
            networks: default_group_networks(),
            message,
        })
    }

    pub fn from_build_error(tag: String, original_type: &str, err: impl Into<String>) -> Arc<Self> {
        Self::new(
            tag,
            &HInvalidOptions {
                raw_config: serde_json::Value::Null,
                original_type: original_type.to_string(),
                err: err.into(),
            },
        )
    }
}

#[async_trait]
impl Dialer for HInvalidOutbound {
    async fn dial_stream(
        &self,
        _cancel: &CancelToken,
        _destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            self.message.clone(),
        ))
    }

    async fn listen_packet(
        &self,
        _cancel: &CancelToken,
        _destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            self.message.clone(),
        ))
    }
}

#[async_trait]
impl Lifecycle for HInvalidOutbound {}

#[async_trait]
impl Outbound for HInvalidOutbound {
    fn outbound_type(&self) -> &str {
        TYPE_HINVALID_CONFIG
    }

    fn tag(&self) -> &str {
        &self.tag
    }

    fn networks(&self) -> &[String] {
        &self.networks
    }

    fn status(&self) -> ProxyStatus {
        ProxyStatus::Failed
    }

    fn status_error(&self) -> Option<String> {
        Some(self.message.clone())
    }
}

pub struct HInvalidEndpoint {
    inner: Arc<HInvalidOutbound>,
}

impl HInvalidEndpoint {
    pub fn new(tag: String, opts: &HInvalidOptions) -> Arc<Self> {
        Arc::new(Self {
            inner: HInvalidOutbound::new(tag, opts),
        })
    }

    pub fn from_build_error(tag: String, original_type: &str, err: impl Into<String>) -> Arc<Self> {
        Arc::new(Self {
            inner: HInvalidOutbound::from_build_error(tag, original_type, err),
        })
    }
}

#[async_trait]
impl Dialer for HInvalidEndpoint {
    async fn dial_stream(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        self.inner.dial_stream(cancel, destination).await
    }

    async fn listen_packet(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        self.inner.listen_packet(cancel, destination).await
    }
}

#[async_trait]
impl Lifecycle for HInvalidEndpoint {}

#[async_trait]
impl Outbound for HInvalidEndpoint {
    fn outbound_type(&self) -> &str {
        TYPE_HINVALID_CONFIG
    }

    fn tag(&self) -> &str {
        self.inner.tag()
    }

    fn networks(&self) -> &[String] {
        self.inner.networks()
    }

    fn status(&self) -> ProxyStatus {
        ProxyStatus::Failed
    }

    fn status_error(&self) -> Option<String> {
        self.inner.status_error()
    }
}

#[async_trait]
impl Endpoint for HInvalidEndpoint {}

// ============================================================================
// 6. HLazyOutbound & HLazyEndpoint (`hlazy`)
// ============================================================================

pub type LazyOutboundFactory =
    Arc<dyn Fn() -> Result<Arc<dyn Outbound>, String> + Send + Sync + 'static>;
pub type LazyEndpointFactory =
    Arc<dyn Fn() -> Result<Arc<dyn Endpoint>, String> + Send + Sync + 'static>;

pub struct HLazyOutbound {
    tag: String,
    original_type: String,
    networks: Vec<String>,
    deps: Vec<String>,
    factory: LazyOutboundFactory,
    instance: RwLock<Option<Arc<dyn Outbound>>>,
    init_lock: AsyncMutex<()>,
    monitoring: Arc<MonitoringHub>,
}

impl HLazyOutbound {
    pub fn new(
        tag: String,
        original_type: String,
        deps: Vec<String>,
        factory: LazyOutboundFactory,
        monitoring: Arc<MonitoringHub>,
    ) -> Arc<Self> {
        Arc::new(Self {
            tag,
            original_type: if original_type.is_empty() {
                TYPE_HLAZY.to_string()
            } else {
                original_type
            },
            networks: default_group_networks(),
            deps,
            factory,
            instance: RwLock::new(None),
            init_lock: AsyncMutex::new(()),
            monitoring,
        })
    }

    async fn ensure_started(&self, cancel: &CancelToken) -> io::Result<Arc<dyn Outbound>> {
        if let Some(inst) = self.instance.read().clone() {
            return Ok(inst);
        }
        let _guard = self.init_lock.lock().await;
        if let Some(inst) = self.instance.read().clone() {
            return Ok(inst);
        }
        let built = (self.factory)().map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("lazy outbound [{}] build failed: {e}", self.tag),
            )
        })?;
        for stage in StartStage::ALL {
            built.start_stage(stage, cancel).await?;
        }
        *self.instance.write() = Some(Arc::clone(&built));
        Ok(built)
    }

    pub async fn rest_if_not_kept(&self) -> io::Result<()> {
        if !self.monitoring.keep_top().is_kept(&self.tag) {
            let taken = self.instance.write().take();
            if let Some(inst) = taken {
                inst.close().await?;
            }
        }
        Ok(())
    }
}

#[async_trait]
impl Dialer for HLazyOutbound {
    async fn dial_stream(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        let inst = self.ensure_started(cancel).await?;
        inst.dial_stream(cancel, destination).await
    }

    async fn listen_packet(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        let inst = self.ensure_started(cancel).await?;
        inst.listen_packet(cancel, destination).await
    }
}

#[async_trait]
impl Lifecycle for HLazyOutbound {
    async fn close(&self) -> io::Result<()> {
        let taken = self.instance.write().take();
        if let Some(inst) = taken {
            inst.close().await?;
        }
        Ok(())
    }
}

#[async_trait]
impl Outbound for HLazyOutbound {
    fn outbound_type(&self) -> &str {
        &self.original_type
    }

    fn tag(&self) -> &str {
        &self.tag
    }

    fn networks(&self) -> &[String] {
        &self.networks
    }

    fn dependencies(&self) -> &[String] {
        &self.deps
    }

    fn status(&self) -> ProxyStatus {
        self.instance
            .read()
            .as_ref()
            .map(|o| o.status())
            .unwrap_or(ProxyStatus::Ready)
    }

    fn status_error(&self) -> Option<String> {
        self.instance.read().as_ref().and_then(|o| o.status_error())
    }

    async fn dial_with_context(
        &self,
        cancel: &CancelToken,
        ctx: &InboundContext,
    ) -> io::Result<BoxStream> {
        let inst = self.ensure_started(cancel).await?;
        inst.dial_with_context(cancel, ctx).await
    }

    async fn listen_packet_with_context(
        &self,
        cancel: &CancelToken,
        ctx: &InboundContext,
    ) -> io::Result<ArcPacketConn> {
        let inst = self.ensure_started(cancel).await?;
        inst.listen_packet_with_context(cancel, ctx).await
    }

    fn close_idle_connections(&self) {
        if !self.monitoring.keep_top().is_kept(&self.tag) {
            if let Some(inst) = self.instance.write().take() {
                tokio::spawn(async move {
                    let _ = inst.close().await;
                });
            }
        } else if let Some(inst) = self.instance.read().clone() {
            inst.close_idle_connections();
        }
    }
}

pub struct HLazyEndpoint {
    tag: String,
    original_type: String,
    networks: Vec<String>,
    deps: Vec<String>,
    held: AtomicBool,
    factory: LazyEndpointFactory,
    instance: RwLock<Option<Arc<dyn Endpoint>>>,
    init_lock: AsyncMutex<()>,
    monitoring: Arc<MonitoringHub>,
}

impl HLazyEndpoint {
    pub fn new(
        tag: String,
        original_type: String,
        deps: Vec<String>,
        factory: LazyEndpointFactory,
        monitoring: Arc<MonitoringHub>,
    ) -> Arc<Self> {
        Arc::new(Self {
            tag,
            original_type: if original_type.is_empty() {
                TYPE_HLAZY.to_string()
            } else {
                original_type
            },
            networks: default_group_networks(),
            deps,
            held: AtomicBool::new(false),
            factory,
            instance: RwLock::new(None),
            init_lock: AsyncMutex::new(()),
            monitoring,
        })
    }

    /// Pins this lazy endpoint (`HoldEndpoint` parity for endpoint-bound DNS servers).
    pub fn hold(&self) {
        self.held.store(true, Ordering::Release);
    }

    async fn ensure_started(&self, cancel: &CancelToken) -> io::Result<Arc<dyn Endpoint>> {
        if let Some(inst) = self.instance.read().clone() {
            return Ok(inst);
        }
        let _guard = self.init_lock.lock().await;
        if let Some(inst) = self.instance.read().clone() {
            return Ok(inst);
        }
        let built = (self.factory)().map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("lazy endpoint [{}] build failed: {e}", self.tag),
            )
        })?;
        for stage in StartStage::ALL {
            built.start_stage(stage, cancel).await?;
        }
        *self.instance.write() = Some(Arc::clone(&built));
        Ok(built)
    }
}

#[async_trait]
impl Dialer for HLazyEndpoint {
    async fn dial_stream(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        let inst = self.ensure_started(cancel).await?;
        inst.dial_stream(cancel, destination).await
    }

    async fn listen_packet(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        let inst = self.ensure_started(cancel).await?;
        inst.listen_packet(cancel, destination).await
    }
}

#[async_trait]
impl Lifecycle for HLazyEndpoint {
    async fn start_stage(&self, stage: StartStage, cancel: &CancelToken) -> io::Result<()> {
        if stage == StartStage::PostStart && self.held.load(Ordering::Acquire) {
            let _ = self.ensure_started(cancel).await?;
        }
        Ok(())
    }

    async fn close(&self) -> io::Result<()> {
        let taken = self.instance.write().take();
        if let Some(inst) = taken {
            inst.close().await?;
        }
        Ok(())
    }
}

#[async_trait]
impl Outbound for HLazyEndpoint {
    fn outbound_type(&self) -> &str {
        &self.original_type
    }

    fn tag(&self) -> &str {
        &self.tag
    }

    fn networks(&self) -> &[String] {
        &self.networks
    }

    fn dependencies(&self) -> &[String] {
        &self.deps
    }

    fn status(&self) -> ProxyStatus {
        self.instance
            .read()
            .as_ref()
            .map(|e| e.status())
            .unwrap_or(ProxyStatus::Ready)
    }

    fn status_error(&self) -> Option<String> {
        self.instance.read().as_ref().and_then(|e| e.status_error())
    }

    fn preferred_domain(&self, domain: &str) -> bool {
        self.instance
            .read()
            .as_ref()
            .is_some_and(|e| e.preferred_domain(domain))
    }

    fn preferred_address(&self, addr: IpAddr) -> bool {
        self.instance
            .read()
            .as_ref()
            .is_some_and(|e| e.preferred_address(addr))
    }

    fn close_idle_connections(&self) {
        if !self.held.load(Ordering::Acquire) && !self.monitoring.keep_top().is_kept(&self.tag) {
            if let Some(inst) = self.instance.write().take() {
                tokio::spawn(async move {
                    let _ = inst.close().await;
                });
            }
        }
    }
}

#[async_trait]
impl Endpoint for HLazyEndpoint {
    fn on_demand(&self) -> bool {
        true
    }

    fn set_keep_idle_connections(&self, keep: bool) {
        self.held.store(keep, Ordering::Release);
    }
}
