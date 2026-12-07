//! Group outbounds (`selector`, `urltest`, `balancer`, `fallback`) and Hiddify graceful/lazy
//! wrappers (`HInvalidOutbound`, `HInvalidEndpoint`, `HLazyOutbound`, `HLazyEndpoint`).

use std::collections::HashMap;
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
use sing::{
    ArcPacketConn, AsyncPacketConn, AsyncStream, BoxStream, CancelToken, Dialer, PacketBuf,
    SocksHost, Socksaddr,
};
use sing_box_common::adapter::{
    Endpoint, InboundContext, Lifecycle, Outbound, OutboundGroup, OutboundManager, ProxyStatus,
    StartStage,
};
use sing_box_common::monitoring::{DEFAULT_URLTEST_URL, MonitoringHub, TIMEOUT_DELAY};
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
// Interruptible Connection Group (`interrupt_exist_connections` zero-leak support)
// ============================================================================

type WatchWaitFuture = Pin<Box<dyn std::future::Future<Output = ()> + Send + Sync>>;

#[derive(Clone)]
struct InterruptTicket {
    rx: tokio::sync::watch::Receiver<bool>,
}

impl InterruptTicket {
    fn is_interrupted(&self) -> bool {
        *self.rx.borrow()
    }

    async fn cancelled(&mut self) {
        while !*self.rx.borrow_and_update() {
            if self.rx.changed().await.is_err() {
                break;
            }
        }
    }
}

struct InterruptGroup {
    tx: Mutex<tokio::sync::watch::Sender<bool>>,
}

impl InterruptGroup {
    fn new() -> Self {
        let (tx, _rx) = tokio::sync::watch::channel(false);
        Self { tx: Mutex::new(tx) }
    }

    fn subscribe(&self) -> InterruptTicket {
        InterruptTicket {
            rx: self.tx.lock().subscribe(),
        }
    }

    fn interrupt_all(&self, external_only: bool, is_external_switch: bool) {
        if external_only && !is_external_switch {
            return;
        }
        let (fresh_tx, _fresh_rx) = tokio::sync::watch::channel(false);
        let old_tx = {
            let mut guard = self.tx.lock();
            std::mem::replace(&mut *guard, fresh_tx)
        };
        let _ = old_tx.send(true);
    }
}

fn interrupted_stream_err() -> io::Error {
    io::Error::new(
        io::ErrorKind::ConnectionAborted,
        "connection interrupted by group switch",
    )
}

fn interrupted_packet_err() -> io::Error {
    io::Error::new(
        io::ErrorKind::ConnectionAborted,
        "packet connection interrupted by group switch",
    )
}

struct InterruptibleStream {
    inner: Option<BoxStream>,
    rx: tokio::sync::watch::Receiver<bool>,
    wait_fut: Option<WatchWaitFuture>,
}

impl InterruptibleStream {
    fn new(inner: BoxStream, ticket: InterruptTicket) -> Self {
        Self {
            inner: Some(inner),
            rx: ticket.rx,
            wait_fut: None,
        }
    }

    /// Registers `cx.waker()` on the group generation watch channel and immediately drops
    /// `self.inner` (closing the old outbound socket) as soon as `interrupt_all` fires.
    fn poll_interrupted(&mut self, cx: &mut Context<'_>) -> bool {
        if self.inner.is_none() || *self.rx.borrow() {
            self.inner = None;
            self.wait_fut = None;
            return true;
        }
        if self.wait_fut.is_none() {
            let mut rx = self.rx.clone();
            self.wait_fut = Some(Box::pin(async move {
                while !*rx.borrow_and_update() {
                    if rx.changed().await.is_err() {
                        break;
                    }
                }
            }));
        }
        if let Some(ref mut fut) = self.wait_fut {
            if fut.as_mut().poll(cx).is_ready() {
                self.inner = None;
                self.wait_fut = None;
                return true;
            }
        }
        false
    }
}

impl AsyncRead for InterruptibleStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.poll_interrupted(cx) {
            return Poll::Ready(Err(interrupted_stream_err()));
        }
        let Some(ref mut s) = self.inner else {
            return Poll::Ready(Err(interrupted_stream_err()));
        };
        Pin::new(&mut **s).poll_read(cx, buf)
    }
}

impl AsyncWrite for InterruptibleStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.poll_interrupted(cx) {
            return Poll::Ready(Err(interrupted_stream_err()));
        }
        let Some(ref mut s) = self.inner else {
            return Poll::Ready(Err(interrupted_stream_err()));
        };
        Pin::new(&mut **s).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.poll_interrupted(cx) {
            return Poll::Ready(Err(interrupted_stream_err()));
        }
        let Some(ref mut s) = self.inner else {
            return Poll::Ready(Err(interrupted_stream_err()));
        };
        Pin::new(&mut **s).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Some(ref mut s) = self.inner else {
            return Poll::Ready(Ok(()));
        };
        Pin::new(&mut **s).poll_shutdown(cx)
    }
}

impl AsyncStream for InterruptibleStream {}

struct InterruptiblePacketConn {
    inner: RwLock<Option<ArcPacketConn>>,
    rx: tokio::sync::watch::Receiver<bool>,
}

impl InterruptiblePacketConn {
    fn new(inner: ArcPacketConn, ticket: InterruptTicket) -> Self {
        Self {
            inner: RwLock::new(Some(inner)),
            rx: ticket.rx,
        }
    }

    async fn close_and_take(&self) {
        let taken = self.inner.write().take();
        if let Some(c) = taken {
            let _ = c.close().await;
        }
    }
}

#[async_trait]
impl AsyncPacketConn for InterruptiblePacketConn {
    async fn read_packet(&self, buf: &mut PacketBuf) -> io::Result<Socksaddr> {
        if *self.rx.borrow() {
            self.close_and_take().await;
            return Err(interrupted_packet_err());
        }
        let Some(conn) = self.inner.read().clone() else {
            return Err(interrupted_packet_err());
        };
        let mut ticket = InterruptTicket {
            rx: self.rx.clone(),
        };
        tokio::select! {
            biased;
            _ = ticket.cancelled() => {
                self.close_and_take().await;
                Err(interrupted_packet_err())
            }
            r = conn.read_packet(buf) => r,
        }
    }

    async fn write_packet(&self, packet: PacketBuf, destination: &Socksaddr) -> io::Result<()> {
        if *self.rx.borrow() {
            self.close_and_take().await;
            return Err(interrupted_packet_err());
        }
        let Some(conn) = self.inner.read().clone() else {
            return Err(interrupted_packet_err());
        };
        let mut ticket = InterruptTicket {
            rx: self.rx.clone(),
        };
        tokio::select! {
            biased;
            _ = ticket.cancelled() => {
                self.close_and_take().await;
                Err(interrupted_packet_err())
            }
            r = conn.write_packet(packet, destination) => r,
        }
    }

    fn local_addr(&self) -> io::Result<Socksaddr> {
        let Some(conn) = self.inner.read().clone() else {
            return Err(interrupted_packet_err());
        };
        conn.local_addr()
    }

    async fn close(&self) -> io::Result<()> {
        self.close_and_take().await;
        Ok(())
    }
}

fn wrap_stream_with_ticket(
    stream: BoxStream,
    interrupt: bool,
    ticket: InterruptTicket,
) -> io::Result<BoxStream> {
    if interrupt {
        if ticket.is_interrupted() {
            drop(stream);
            return Err(interrupted_stream_err());
        }
        Ok(Box::new(InterruptibleStream::new(stream, ticket)))
    } else {
        Ok(stream)
    }
}

fn wrap_packet_with_ticket(
    conn: ArcPacketConn,
    interrupt: bool,
    ticket: InterruptTicket,
) -> io::Result<ArcPacketConn> {
    if interrupt {
        if ticket.is_interrupted() {
            tokio::spawn(async move {
                let _ = conn.close().await;
            });
            return Err(interrupted_packet_err());
        }
        Ok(Arc::new(InterruptiblePacketConn::new(conn, ticket)))
    } else {
        Ok(conn)
    }
}

async fn await_stream_guarded<F>(
    fut: F,
    interrupt: bool,
    mut ticket: InterruptTicket,
) -> io::Result<BoxStream>
where
    F: std::future::Future<Output = io::Result<BoxStream>>,
{
    let s = if interrupt {
        tokio::select! {
            biased;
            _ = ticket.cancelled() => return Err(interrupted_stream_err()),
            res = fut => res?,
        }
    } else {
        fut.await?
    };
    wrap_stream_with_ticket(s, interrupt, ticket)
}

async fn await_packet_guarded<F>(
    fut: F,
    interrupt: bool,
    mut ticket: InterruptTicket,
) -> io::Result<ArcPacketConn>
where
    F: std::future::Future<Output = io::Result<ArcPacketConn>>,
{
    let p = if interrupt {
        tokio::select! {
            biased;
            _ = ticket.cancelled() => return Err(interrupted_packet_err()),
            res = fut => res?,
        }
    } else {
        fut.await?
    };
    wrap_packet_with_ticket(p, interrupt, ticket)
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
        // Subscribe BEFORE reading `selected` so an overlapping `select_outbound` aborts this dial too
        let ticket = self.interrupt_group.subscribe();
        let out = self.current_outbound()?;
        await_stream_guarded(
            out.dial_stream(cancel, destination),
            self.should_interrupt(),
            ticket,
        )
        .await
    }

    async fn listen_packet(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        let ticket = self.interrupt_group.subscribe();
        let out = self.current_outbound()?;
        await_packet_guarded(
            out.listen_packet(cancel, destination),
            self.should_interrupt(),
            ticket,
        )
        .await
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
        let ticket = self.interrupt_group.subscribe();
        let out = self.current_outbound()?;
        await_stream_guarded(
            out.dial_with_context(cancel, ctx),
            self.should_interrupt(),
            ticket,
        )
        .await
    }

    async fn listen_packet_with_context(
        &self,
        cancel: &CancelToken,
        ctx: &InboundContext,
    ) -> io::Result<ArcPacketConn> {
        let ticket = self.interrupt_group.subscribe();
        let out = self.current_outbound()?;
        await_packet_guarded(
            out.listen_packet_with_context(cancel, ctx),
            self.should_interrupt(),
            ticket,
        )
        .await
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
        let prev = {
            let mut sel = self.selected.write();
            if sel.as_str() == tag {
                None
            } else {
                Some(std::mem::replace(&mut *sel, tag.to_string()))
            }
        };
        self.monitoring
            .keep_top()
            .pin_selector_choice(tag.to_string());
        if let Some(prev_tag) = prev {
            if self.should_interrupt() {
                self.interrupt_group.interrupt_all(false, true);
            }
            if let Some(prev_ob) = self.outbound_manager.outbound(&prev_tag) {
                prev_ob.close_idle_connections();
            }
        }
        if !self.tag.is_empty() {
            self.monitoring.signal_change(&self.tag);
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
        let is_member_alive = |m: &str| -> Option<u16> {
            if !self.monitoring.keep_top().is_kept(m) {
                return None;
            }
            self.monitoring
                .confirmed_history(&self.tag, m)
                .filter(|h| h.is_alive())
                .map(|h| h.delay_ms)
        };

        let next = if self.failover_mode {
            // H: `mode: failover` keeps the current healthy member, or falls back in config order
            if is_member_alive(&current).is_some() {
                current.clone()
            } else {
                self.members
                    .iter()
                    .find(|m| is_member_alive(m).is_some())
                    .cloned()
                    .unwrap_or_else(|| current.clone())
            }
        } else {
            let mut best_tag: Option<String> = None;
            let mut best_delay = u16::MAX;
            for m in &self.members {
                if let Some(d) = is_member_alive(m) {
                    if d < best_delay {
                        best_delay = d;
                        best_tag = Some(m.clone());
                    }
                }
            }
            if let Some(bt) = best_tag {
                match is_member_alive(&current) {
                    Some(cd) if cd <= best_delay.saturating_add(self.tolerance) => current.clone(),
                    _ => bt,
                }
            } else {
                current.clone()
            }
        };

        if next != current {
            *self.selected.write() = next;
            if self.should_interrupt() {
                self.interrupt_group.interrupt_all(false, false);
            }
            if let Some(prev_ob) = self.outbound_manager.outbound(&current) {
                prev_ob.close_idle_connections();
            }
            if !self.tag.is_empty() {
                self.monitoring.signal_change(&self.tag);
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
        let ticket = self.interrupt_group.subscribe();
        let out = self.current_outbound()?;
        await_stream_guarded(
            out.dial_stream(cancel, destination),
            self.should_interrupt(),
            ticket,
        )
        .await
    }

    async fn listen_packet(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        let ticket = self.interrupt_group.subscribe();
        let out = self.current_outbound()?;
        await_packet_guarded(
            out.listen_packet(cancel, destination),
            self.should_interrupt(),
            ticket,
        )
        .await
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
        let ticket = self.interrupt_group.subscribe();
        let out = self.current_outbound()?;
        await_stream_guarded(
            out.dial_with_context(cancel, ctx),
            self.should_interrupt(),
            ticket,
        )
        .await
    }

    async fn listen_packet_with_context(
        &self,
        cancel: &CancelToken,
        ctx: &InboundContext,
    ) -> io::Result<ArcPacketConn> {
        let ticket = self.interrupt_group.subscribe();
        let out = self.current_outbound()?;
        await_packet_guarded(
            out.listen_packet_with_context(cancel, ctx),
            self.should_interrupt(),
            ticket,
        )
        .await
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
    Pool,
    Random,
    RoundRobin,
    ConsistentHashing,
    StickySessions,
}

impl BalancerStrategy {
    fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "pool" => Self::Pool,
            "random" => Self::Random,
            "round-robin" | "round_robin" | "rr" => Self::RoundRobin,
            "consistent-hashing" | "consistent_hashing" | "hash" => Self::ConsistentHashing,
            "sticky-sessions" | "sticky_sessions" | "sticky" => Self::StickySessions,
            _ => Self::LowestDelay,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::LowestDelay => "lowest-delay",
            Self::Pool => "pool",
            Self::Random => "random",
            Self::RoundRobin => "round-robin",
            Self::ConsistentHashing => "consistent-hashing",
            Self::StickySessions => "sticky-sessions",
        }
    }
}

/// Effective score `delay + jitter_weight * jitter` capped strictly below `TIMEOUT_DELAY`
/// (`protocol/group/balancer/h_jitter.go:withJitter` `a558b3846` parity).
pub fn score_with_jitter(delay_ms: u16, jitter_ms: u16, weight: f64) -> u16 {
    if weight <= 0.0 || jitter_ms == 0 || delay_ms == 0 || delay_ms == TIMEOUT_DELAY {
        return delay_ms;
    }
    let score = (delay_ms as f64) + weight * (jitter_ms as f64);
    if score >= (TIMEOUT_DELAY as f64) {
        TIMEOUT_DELAY - 1
    } else {
        score as u16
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
    jitter_weight: f64,
    ttl: Duration,
    max_retry: usize,
    pool_size: usize,
    raw_pool: i32,
    sticky_fields: Vec<String>,
    interrupt_exist: bool,
    interrupt_external: AtomicBool,
    interrupt_group: InterruptGroup,
    rr_cursor: AtomicUsize,
    sticky_map: Mutex<HashMap<u64, (String, Instant)>>,
    shown_member: RwLock<String>,
    outbound_manager: Arc<dyn OutboundManager>,
    monitoring: Arc<MonitoringHub>,
}

const DEFAULT_CONSISTENT_HASH_MAX_RETRY: usize = 3;
const FNV1A_64_OFFSET: u64 = 0xcbf29ce484222325;
const FNV1A_64_PRIME: u64 = 0x00000100000001b3;

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash = FNV1A_64_OFFSET;
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(FNV1A_64_PRIME);
    }
    hash
}

fn jump_hash(mut key: u64, buckets: i32) -> usize {
    if buckets <= 1 {
        return 0;
    }
    let mut b: i64 = -1;
    let mut j: i64 = 0;
    while j < buckets as i64 {
        b = j;
        key = key.wrapping_mul(2862933555777941757).wrapping_add(1);
        j = ((b + 1) as f64 * (((1i64 << 31) as f64) / (((key >> 33) + 1) as f64))) as i64;
    }
    b.max(0) as usize
}

fn registrable_domain(host: &str) -> &str {
    let trimmed = host.trim_end_matches('.');
    let labels: Vec<&str> = trimmed.split('.').filter(|s| !s.is_empty()).collect();
    if labels.len() <= 2 {
        return trimmed;
    }
    let sld = labels[labels.len() - 2];
    let tld = labels[labels.len() - 1];
    let two_part_suffix = matches!(
        (sld, tld),
        ("co" | "org" | "ac" | "gov" | "net" | "edu", "uk" | "jp" | "kr" | "in" | "ir" | "za" | "nz" | "il")
            | ("com" | "net" | "org" | "edu" | "gov", "au" | "cn" | "br" | "hk" | "tw" | "sg" | "tr" | "mx" | "ar")
    );
    let keep = if two_part_suffix && labels.len() >= 3 { 3 } else { 2 };
    let tail_len: usize = labels[labels.len() - keep..]
        .iter()
        .map(|l| l.len())
        .sum::<usize>()
        + (keep - 1);
    &trimmed[trimmed.len() - tail_len..]
}

/// Extracts the destination site key for `consistent-hashing` (`balancer/common.go:getKey` parity).
fn consistent_hash_site_key(ctx: Option<&InboundContext>, dest: &Socksaddr) -> String {
    let raw_host = match &dest.host {
        SocksHost::Fqdn(fqdn) if !fqdn.is_empty() => fqdn.as_str(),
        _ => ctx.map(|c| c.domain.as_str()).unwrap_or(""),
    };
    if !raw_host.is_empty() {
        if raw_host.parse::<IpAddr>().is_ok() {
            return raw_host.to_string();
        }
        let lower = raw_host.trim_end_matches('.').to_ascii_lowercase();
        if !lower.is_empty() {
            return registrable_domain(&lower).to_string();
        }
    }
    if let Some(c) = ctx {
        if let Some(first_ip) = c.destination_addresses.first() {
            return first_ip.to_string();
        }
    }
    dest.ip().map(|ip| ip.to_string()).unwrap_or_default()
}

impl BalancerOutbound {
    fn resolve_max_retry(strategy: BalancerStrategy, raw_max_retry: i32) -> usize {
        if raw_max_retry <= 0 {
            match strategy {
                BalancerStrategy::ConsistentHashing => DEFAULT_CONSISTENT_HASH_MAX_RETRY,
                _ => 2,
            }
        } else {
            raw_max_retry as usize
        }
    }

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
        let max_retry = Self::resolve_max_retry(strategy, opts.max_retry);
        let pool_size = if opts.pool <= 0 {
            opts.outbounds.len()
        } else {
            (opts.pool as usize).min(opts.outbounds.len())
        };

        Ok(Arc::new(Self {
            tag,
            networks: default_group_networks(),
            members: opts.outbounds.clone(),
            strategy,
            tolerance: opts.tolerance,
            tolerance_ratio: opts.tolerance_ratio,
            delay_acceptable_ratio: opts.delay_acceptable_ratio,
            jitter_weight: opts.jitter_weight,
            ttl,
            max_retry,
            pool_size,
            raw_pool: opts.pool,
            sticky_fields: opts.sticky_hash.to_vec(),
            interrupt_exist: opts.interrupt_exist_connections,
            interrupt_external: AtomicBool::new(false),
            interrupt_group: InterruptGroup::new(),
            rr_cursor: AtomicUsize::new(0),
            sticky_map: Mutex::new(HashMap::new()),
            shown_member: RwLock::new(String::new()),
            outbound_manager: Arc::clone(&ctx.outbound_manager),
            monitoring: Arc::clone(&ctx.monitoring),
        }))
    }

    fn should_interrupt(&self) -> bool {
        self.interrupt_exist || self.interrupt_external.load(Ordering::Acquire)
    }

    fn effective_ratio(&self) -> f64 {
        if self.tolerance_ratio > 0.0 {
            self.tolerance_ratio
        } else if self.delay_acceptable_ratio > 0.0 {
            self.delay_acceptable_ratio
        } else {
            1.15
        }
    }

    fn max_allowed_delay(&self, best: u16) -> u16 {
        let ratio = self.effective_ratio().max(1.0);
        ((best as f64 * ratio) as u16).saturating_add(self.tolerance.max(25))
    }

    /// Reports whether this balancer routes every connection through one member at a time:
    /// `lowest-delay`, or `pool` with `pool == 1` (`Balancer.SendsThroughOne` `a558b3846` parity).
    pub fn sends_through_one(&self) -> bool {
        self.strategy == BalancerStrategy::LowestDelay
            || (self.strategy == BalancerStrategy::Pool && self.raw_pool == 1)
    }

    fn classify_members(&self) -> (Vec<(String, u16)>, Vec<String>) {
        let mut measured: Vec<(String, u16)> = Vec::new();
        let mut unmeasured: Vec<String> = Vec::new();
        for m in &self.members {
            if !self.monitoring.keep_top().is_kept(m) {
                continue;
            }
            let Some(out) = self.outbound_manager.outbound(m) else {
                continue;
            };
            if out.outbound_type() == TYPE_HINVALID_CONFIG {
                continue;
            }
            match self.monitoring.confirmed_history(&self.tag, m) {
                Some(h) if h.is_alive() => {
                    let scored = score_with_jitter(h.delay_ms, h.jitter_ms, self.jitter_weight);
                    measured.push((m.clone(), scored));
                }
                Some(_) => {
                    // Tested and failed/timed out (`delay_ms == TIMEOUT_DELAY` or `error.is_some()`): exclude
                }
                None => unmeasured.push(m.clone()),
            }
        }
        measured.sort_by_key(|(_, d)| *d);
        (measured, unmeasured)
    }

    /// Computes and stabilizes the healthy representative member for `now_selected()`
    /// (`lowest_delay.go` + `v2/hcore/proxy_info.go:spreadMember` 1:1 parity).
    fn recompute_representative(&self) -> String {
        let (measured, unmeasured) = self.classify_members();
        let current = self.shown_member.read().clone();

        let next = if let Some((best_tag, best_delay)) = measured.first() {
            let max_allowed = self.max_allowed_delay(*best_delay);
            let keep_current = !current.is_empty()
                && measured
                    .iter()
                    .find(|(t, _)| t == &current)
                    .is_some_and(|(_, d)| *d <= max_allowed);
            if keep_current {
                current.clone()
            } else {
                best_tag.clone()
            }
        } else if !unmeasured.is_empty() {
            if unmeasured.iter().any(|t| t == &current) {
                current.clone()
            } else {
                unmeasured[0].clone()
            }
        } else {
            self.members.first().cloned().unwrap_or_default()
        };

        if next != current {
            *self.shown_member.write() = next.clone();
            if self.sends_through_one() && !current.is_empty() {
                if self.should_interrupt() {
                    self.interrupt_group.interrupt_all(false, false);
                }
                if let Some(prev_ob) = self.outbound_manager.outbound(&current) {
                    prev_ob.close_idle_connections();
                }
                if !self.tag.is_empty() {
                    self.monitoring.signal_change(&self.tag);
                }
            }
        }
        next
    }

    fn candidate_pool(&self) -> Vec<String> {
        let (measured, unmeasured) = self.classify_members();
        if measured.is_empty() {
            if !unmeasured.is_empty() {
                return unmeasured;
            }
            return self.members.clone();
        }
        let best = measured[0].1;
        let max_allowed = self.max_allowed_delay(best);
        let mut pool: Vec<String> = measured
            .iter()
            .filter(|(_, d)| *d <= max_allowed)
            .take(self.pool_size.max(1))
            .map(|(t, _)| t.clone())
            .collect();
        if pool.is_empty() {
            pool.push(measured[0].0.clone());
        }
        pool
    }

    fn hash_ctx(&self, ctx: Option<&InboundContext>, dest: &Socksaddr) -> u64 {
        let mut buf = String::new();
        if let Some(c) = ctx {
            if self.sticky_fields.is_empty() {
                buf.push_str(&c.source.ip().map(|ip| ip.to_string()).unwrap_or_default());
                buf.push('\0');
                buf.push_str(c.effective_domain());
                buf.push('\0');
                buf.push_str(&dest.host_str());
            } else {
                for f in &self.sticky_fields {
                    match f.as_str() {
                        "inbound" => buf.push_str(&c.inbound),
                        "source" | "src_ip" | "source_ip" => {
                            if let Some(ip) = c.source.ip() {
                                buf.push_str(&ip.to_string());
                            }
                        }
                        "destination" | "dst" => buf.push_str(&dest.to_string()),
                        "domain" => buf.push_str(c.effective_domain()),
                        "user" => buf.push_str(&c.user),
                        "process" => {
                            if let Some(ref p) = c.process_info {
                                buf.push_str(&p.process_name);
                            }
                        }
                        _ => buf.push_str(f),
                    }
                    buf.push('\0');
                }
            }
        } else {
            buf.push_str(&dest.to_string());
        }
        fnv1a_64(buf.as_bytes())
    }

    fn pick_ordered(&self, ctx: Option<&InboundContext>, dest: &Socksaddr) -> Vec<String> {
        let rep = self.recompute_representative();
        let pool = self.candidate_pool();
        if pool.is_empty() {
            return self.members.clone();
        }
        if self.strategy == BalancerStrategy::ConsistentHashing {
            let buckets = self.members.len() as i32;
            let mut key = fnv1a_64(consistent_hash_site_key(ctx, dest).as_bytes());
            let mut ordered = Vec::with_capacity(pool.len());
            for _ in 0..self.max_retry {
                let idx = jump_hash(key, buckets);
                key = key.wrapping_add(1);
                let candidate = &self.members[idx];
                if pool.iter().any(|t| t == candidate) && !ordered.iter().any(|t| t == candidate) {
                    ordered.push(candidate.clone());
                }
            }
            for item in &pool {
                if !ordered.iter().any(|t| t == item) {
                    ordered.push(item.clone());
                }
            }
            if ordered.is_empty() {
                let fallback_idx = jump_hash(key, buckets);
                ordered.push(self.members[fallback_idx].clone());
            }
            return ordered;
        }
        let primary_idx = match self.strategy {
            BalancerStrategy::LowestDelay => pool.iter().position(|t| t == &rep).unwrap_or(0),
            BalancerStrategy::Pool => {
                if self.raw_pool == 1 {
                    0
                } else {
                    let key = self.hash_ctx(ctx, dest);
                    (key as usize) % pool.len()
                }
            }
            BalancerStrategy::Random => rand::thread_rng().gen_range(0..pool.len()),
            BalancerStrategy::RoundRobin => {
                self.rr_cursor.fetch_add(1, Ordering::Relaxed) % pool.len()
            }
            BalancerStrategy::ConsistentHashing => unreachable!(),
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
        let mut ticket = self.interrupt_group.subscribe();
        let interrupt = self.should_interrupt();
        let ordered = self.pick_ordered(None, destination);
        let mut last_err = None;
        for tag in ordered.into_iter().take(self.max_retry.max(1)) {
            let out = lookup_member(&self.outbound_manager, &tag)?;
            let attempt = if interrupt {
                tokio::select! {
                    biased;
                    _ = ticket.cancelled() => return Err(interrupted_stream_err()),
                    res = out.dial_stream(cancel, destination) => res,
                }
            } else {
                out.dial_stream(cancel, destination).await
            };
            match attempt {
                Ok(s) => {
                    if self.sends_through_one() {
                        *self.shown_member.write() = tag;
                    }
                    return wrap_stream_with_ticket(s, interrupt, ticket);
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
        let mut ticket = self.interrupt_group.subscribe();
        let interrupt = self.should_interrupt();
        let ordered = self.pick_ordered(None, destination);
        let mut last_err = None;
        for tag in ordered.into_iter().take(self.max_retry.max(1)) {
            let out = lookup_member(&self.outbound_manager, &tag)?;
            let attempt = if interrupt {
                tokio::select! {
                    biased;
                    _ = ticket.cancelled() => return Err(interrupted_packet_err()),
                    res = out.listen_packet(cancel, destination) => res,
                }
            } else {
                out.listen_packet(cancel, destination).await
            };
            match attempt {
                Ok(p) => {
                    if self.sends_through_one() {
                        *self.shown_member.write() = tag;
                    }
                    return wrap_packet_with_ticket(p, interrupt, ticket);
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
        let mut ticket = self.interrupt_group.subscribe();
        let interrupt = self.should_interrupt();
        let ordered = self.pick_ordered(Some(ctx), &ctx.destination);
        let mut last_err = None;
        for tag in ordered.into_iter().take(self.max_retry.max(1)) {
            let out = lookup_member(&self.outbound_manager, &tag)?;
            let attempt = if interrupt {
                tokio::select! {
                    biased;
                    _ = ticket.cancelled() => return Err(interrupted_stream_err()),
                    res = out.dial_with_context(cancel, ctx) => res,
                }
            } else {
                out.dial_with_context(cancel, ctx).await
            };
            match attempt {
                Ok(s) => {
                    if self.sends_through_one() {
                        *self.shown_member.write() = tag;
                    }
                    return wrap_stream_with_ticket(s, interrupt, ticket);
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
        let mut ticket = self.interrupt_group.subscribe();
        let interrupt = self.should_interrupt();
        let ordered = self.pick_ordered(Some(ctx), &ctx.destination);
        let mut last_err = None;
        for tag in ordered.into_iter().take(self.max_retry.max(1)) {
            let out = lookup_member(&self.outbound_manager, &tag)?;
            let attempt = if interrupt {
                tokio::select! {
                    biased;
                    _ = ticket.cancelled() => return Err(interrupted_packet_err()),
                    res = out.listen_packet_with_context(cancel, ctx) => res,
                }
            } else {
                out.listen_packet_with_context(cancel, ctx).await
            };
            match attempt {
                Ok(p) => {
                    if self.sends_through_one() {
                        *self.shown_member.write() = tag;
                    }
                    return wrap_packet_with_ticket(p, interrupt, ticket);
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
        self.recompute_representative()
    }

    fn all_members(&self) -> Vec<String> {
        self.members.clone()
    }

    fn set_interrupt_external(&self, interrupt: bool) {
        self.interrupt_external.store(interrupt, Ordering::Release);
    }

    fn is_spreading_balancer(&self) -> bool {
        !self.sends_through_one()
    }

    fn balancer_strategy_name(&self) -> Option<&str> {
        Some(self.strategy.as_str())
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
            io::ErrorKind::PermissionDenied,
            format!("operation not permitted: {}", self.message),
        ))
    }

    async fn listen_packet(
        &self,
        _cancel: &CancelToken,
        _destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("operation not permitted: {}", self.message),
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

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn test_interruptible_stream_wakes_pending_read_and_closes_peer_immediately() {
        let group = InterruptGroup::new();
        let (client_raw, mut server_raw) = tokio::io::duplex(4096);
        let mut wrapped: BoxStream =
            wrap_stream_with_ticket(Box::new(client_raw), true, group.subscribe()).unwrap();

        let read_task = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            wrapped.read(&mut buf).await
        });

        // Give `read_task` time to park in `Poll::Pending`
        tokio::time::sleep(Duration::from_millis(20)).await;
        group.interrupt_all(false, true);

        let res = tokio::time::timeout(Duration::from_millis(200), read_task)
            .await
            .expect("pending read must wake immediately on group switch")
            .unwrap();
        let err = res.expect_err("read must abort on switch");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);

        // Server side must observe immediate EOF/BrokenPipe because `self.inner` was dropped synchronously
        let write_after = server_raw.write_all(b"leaked-bytes").await;
        assert!(write_after.is_err());
    }

    #[tokio::test]
    async fn test_in_flight_dial_aborted_when_group_switches_mid_handshake() {
        let group = InterruptGroup::new();
        let ticket = group.subscribe();

        let slow_dial = tokio::spawn(async move {
            await_stream_guarded(
                async {
                    tokio::time::sleep(Duration::from_secs(10)).await;
                    let (a, _b) = tokio::io::duplex(64);
                    Ok(Box::new(a) as BoxStream)
                },
                true,
                ticket,
            )
            .await
        });

        tokio::time::sleep(Duration::from_millis(20)).await;
        group.interrupt_all(false, true);

        let outcome = tokio::time::timeout(Duration::from_millis(200), slow_dial)
            .await
            .expect("in-flight dial must abort immediately on switch")
            .unwrap();
        assert_eq!(outcome.err().unwrap().kind(), io::ErrorKind::ConnectionAborted);
    }

    struct StubOutbound {
        tag: String,
        networks: Vec<String>,
    }

    impl StubOutbound {
        fn new(tag: &str) -> Arc<Self> {
            Arc::new(Self {
                tag: tag.to_string(),
                networks: default_group_networks(),
            })
        }
    }

    #[async_trait]
    impl Dialer for StubOutbound {
        async fn dial_stream(&self, _cancel: &CancelToken, _dest: &Socksaddr) -> io::Result<BoxStream> {
            let (a, _b) = tokio::io::duplex(64);
            Ok(Box::new(a))
        }

        async fn listen_packet(
            &self,
            _cancel: &CancelToken,
            _dest: &Socksaddr,
        ) -> io::Result<ArcPacketConn> {
            Err(io::Error::new(io::ErrorKind::Unsupported, "stub"))
        }
    }

    #[async_trait]
    impl Lifecycle for StubOutbound {}

    #[async_trait]
    impl Outbound for StubOutbound {
        fn outbound_type(&self) -> &str {
            "stub"
        }

        fn tag(&self) -> &str {
            &self.tag
        }

        fn networks(&self) -> &[String] {
            &self.networks
        }
    }

    fn make_tested_consistent_hash_balancer(
        max_retry: i32,
    ) -> (BalancerOutbound, Arc<MonitoringHub>) {
        let registry = Arc::new(sing_box_common::adapter::SimpleOutboundRegistry::new());
        for t in ["a", "b", "c"] {
            registry.register(StubOutbound::new(t));
        }
        let monitoring = MonitoringHub::new(None, false);
        for (t, delay_ms) in [("a", 100u16), ("b", 110u16), ("c", 120u16)] {
            monitoring.record_history(
                t,
                sing_box_common::monitoring::URLTestHistory {
                    timestamp_unix_ms: 1_000,
                    delay_ms,
                    ..Default::default()
                },
            );
        }
        let strategy = BalancerStrategy::ConsistentHashing;
        let balancer = BalancerOutbound {
            tag: "bal".to_string(),
            networks: default_group_networks(),
            members: vec!["a".to_string(), "b".to_string(), "c".to_string()],
            strategy,
            tolerance: 0,
            tolerance_ratio: 0.0,
            delay_acceptable_ratio: 2.0,
            jitter_weight: 0.0,
            ttl: Duration::from_secs(600),
            max_retry: BalancerOutbound::resolve_max_retry(strategy, max_retry),
            pool_size: 3,
            raw_pool: 3,
            sticky_fields: Vec::new(),
            interrupt_exist: false,
            interrupt_external: AtomicBool::new(false),
            interrupt_group: InterruptGroup::new(),
            rr_cursor: AtomicUsize::new(0),
            sticky_map: Mutex::new(HashMap::new()),
            shown_member: RwLock::new(String::new()),
            outbound_manager: registry,
            monitoring: Arc::clone(&monitoring),
        };
        (balancer, monitoring)
    }

    fn sample_hash_sites() -> Vec<(InboundContext, Socksaddr)> {
        (0..100)
            .map(|i| {
                let domain = format!("site{i}.example");
                let dest = Socksaddr::from_host_port(&domain, 443);
                let ctx = InboundContext {
                    domain,
                    destination: dest.clone(),
                    ..Default::default()
                };
                (ctx, dest)
            })
            .collect()
    }

    #[test]
    fn test_consistent_hashing_spreads_sites() {
        let (balancer, _) = make_tested_consistent_hash_balancer(0);
        assert_eq!(balancer.max_retry, 3);
        let mut counts: HashMap<String, usize> = HashMap::new();
        for (ctx, dest) in sample_hash_sites() {
            let picked = balancer.pick_ordered(Some(&ctx), &dest);
            *counts.entry(picked[0].clone()).or_insert(0) += 1;
        }
        assert_eq!(counts.len(), 3, "sites per member: {counts:?}");
    }

    #[test]
    fn test_consistent_hashing_stable_across_reconnects() {
        let (first, _) = make_tested_consistent_hash_balancer(3);
        let (second, _) = make_tested_consistent_hash_balancer(3);
        let mut moved = 0usize;
        for (ctx, dest) in sample_hash_sites() {
            if first.pick_ordered(Some(&ctx), &dest)[0] != second.pick_ordered(Some(&ctx), &dest)[0]
            {
                moved += 1;
            }
        }
        assert_eq!(moved, 0, "sites moved across reconnect");
    }

    #[test]
    fn test_consistent_hashing_member_down() {
        let (balancer, monitoring) = make_tested_consistent_hash_balancer(0);
        let sites = sample_hash_sites();
        let mut before = HashMap::new();
        for (ctx, dest) in &sites {
            before.insert(
                ctx.domain.clone(),
                balancer.pick_ordered(Some(ctx), dest)[0].clone(),
            );
        }
        monitoring.record_history(
            "b",
            sing_box_common::monitoring::URLTestHistory {
                timestamp_unix_ms: 2_000,
                delay_ms: sing_box_common::monitoring::TIMEOUT_DELAY,
                error: Some("timeout".to_string()),
                ..Default::default()
            },
        );
        for (ctx, dest) in &sites {
            let tag = &balancer.pick_ordered(Some(ctx), dest)[0];
            assert_ne!(tag, "b", "dead member selected for {}", ctx.domain);
            if before[&ctx.domain] != "b" {
                assert_eq!(&before[&ctx.domain], tag, "healthy site moved for {}", ctx.domain);
            }
        }
    }

    #[test]
    fn test_balancer_jitter_weight_and_sends_through_one() {
        // `a` has lower raw delay (90ms) but huge jitter (80ms -> score 90 + 2*80 = 250ms);
        // `b` has steady 110ms delay and 5ms jitter (-> score 120ms), so `b` wins!
        let (mut balancer, monitoring) = make_tested_consistent_hash_balancer(0);
        balancer.strategy = BalancerStrategy::LowestDelay;
        balancer.jitter_weight = 2.0;
        assert!(balancer.sends_through_one());
        assert!(!balancer.is_spreading_balancer());

        monitoring.record_history(
            "a",
            sing_box_common::monitoring::URLTestHistory {
                timestamp_unix_ms: 1_000,
                delay_ms: 90,
                jitter_ms: 80,
                ..Default::default()
            },
        );
        monitoring.record_history(
            "b",
            sing_box_common::monitoring::URLTestHistory {
                timestamp_unix_ms: 1_000,
                delay_ms: 110,
                jitter_ms: 5,
                ..Default::default()
            },
        );
        monitoring.record_history(
            "c",
            sing_box_common::monitoring::URLTestHistory {
                timestamp_unix_ms: 1_000,
                delay_ms: 200,
                jitter_ms: 2,
                ..Default::default()
            },
        );
        assert_eq!(balancer.now_selected(), "b");

        // `pool` of 1 slot also reports `sends_through_one() == true` (`a558b3846`)
        balancer.strategy = BalancerStrategy::Pool;
        balancer.raw_pool = 1;
        balancer.pool_size = 1;
        assert!(balancer.sends_through_one());
        balancer.raw_pool = 2;
        balancer.pool_size = 2;
        assert!(!balancer.sends_through_one());
    }
}
