use std::collections::{BTreeMap, HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use parking_lot::{Mutex, RwLock};
use serde::Serialize;
use sing::{ArcPacketConn, AsyncPacketConn, AsyncStream, BoxStream, CancelToken, PacketBuf, Socksaddr};
use sing_box_common::adapter::{ConnectionTracker, InboundContext, Outbound};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize)]
pub struct ConnectionMetadataView {
    pub network: String,
    #[serde(rename = "type")]
    pub inbound_type: String,
    #[serde(rename = "sourceIP")]
    pub source_ip: String,
    #[serde(rename = "destinationIP")]
    pub destination_ip: String,
    #[serde(rename = "sourcePort")]
    pub source_port: String,
    #[serde(rename = "destinationPort")]
    pub destination_port: String,
    pub host: String,
    #[serde(rename = "dnsMode")]
    pub dns_mode: String,
    #[serde(rename = "processPath")]
    pub process_path: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConnectionSnapshot {
    pub id: String,
    pub metadata: ConnectionMetadataView,
    pub upload: u64,
    pub download: u64,
    #[serde(rename = "startTimeUnixMs")]
    pub start_time_unix_ms: u64,
    pub chains: Vec<String>,
    pub rule: String,
    #[serde(rename = "rulePayload")]
    pub rule_payload: String,
}

const MAX_BLOCKED_EVENTS: usize = 200;

#[derive(Debug, Clone, Serialize)]
pub struct BlockedAttemptSnapshot {
    pub id: String,
    #[serde(rename = "timestampMs")]
    pub timestamp_ms: u64,
    pub metadata: ConnectionMetadataView,
    pub rule: String,
    #[serde(rename = "rulePayload")]
    pub rule_payload: String,
    #[serde(rename = "rejectMode")]
    pub reject_mode: String,
}

struct ActiveConnection {
    id: String,
    metadata: ConnectionMetadataView,
    context: InboundContext,
    upload: AtomicU64,
    download: AtomicU64,
    start_time_unix_ms: u64,
    chains: Vec<String>,
    rule: String,
    inbound_tag: String,
    outbound_tag: String,
    user: String,
    cancel: CancelToken,
}

#[derive(Default)]
struct CounterPair {
    uplink: AtomicU64,
    downlink: AtomicU64,
}

/// Unified active connection and cumulative traffic manager powering Clash API
/// (`/connections`, `/traffic`) and V2Ray gRPC `StatsService` (`inbound>>>tag>>>traffic>>>uplink`, etc.).
#[derive(Clone, Default)]
pub struct ConnectionManager {
    core: Arc<ConnectionManagerCore>,
}

#[derive(Default)]
struct ConnectionManagerCore {
    active: RwLock<HashMap<String, Arc<ActiveConnection>>>,
    blocked_ring: RwLock<VecDeque<BlockedAttemptSnapshot>>,
    total_blocked: AtomicU64,
    total_upload: AtomicU64,
    total_download: AtomicU64,
    inbound_stats: RwLock<HashMap<String, Arc<CounterPair>>>,
    outbound_stats: RwLock<HashMap<String, Arc<CounterPair>>>,
    user_stats: RwLock<HashMap<String, Arc<CounterPair>>>,
}

impl ConnectionManager {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn total_upload(&self) -> u64 {
        self.core.total_upload.load(Ordering::Relaxed)
    }

    pub fn total_download(&self) -> u64 {
        self.core.total_download.load(Ordering::Relaxed)
    }

    pub fn outbound_traffic(&self, tag: &str) -> (u64, u64) {
        if let Some(pair) = self.core.outbound_stats.read().get(tag) {
            (
                pair.uplink.load(Ordering::Relaxed),
                pair.downlink.load(Ordering::Relaxed),
            )
        } else {
            (0, 0)
        }
    }

    pub fn active_count(&self) -> usize {
        self.core.active.read().len()
    }

    pub fn snapshots(&self) -> Vec<ConnectionSnapshot> {
        self.core
            .active
            .read()
            .values()
            .map(|c| ConnectionSnapshot {
                id: c.id.clone(),
                metadata: c.metadata.clone(),
                upload: c.upload.load(Ordering::Relaxed),
                download: c.download.load(Ordering::Relaxed),
                start_time_unix_ms: c.start_time_unix_ms,
                chains: c.chains.clone(),
                rule: c.rule.clone(),
                rule_payload: String::new(),
            })
            .collect()
    }

    pub fn close_connection(&self, id: &str) -> bool {
        if let Some(conn) = self.core.active.write().remove(id) {
            conn.cancel.cancel();
            true
        } else {
            false
        }
    }

    pub fn close_all_connections(&self) -> usize {
        let mut map = self.core.active.write();
        let count = map.len();
        for (_, conn) in map.drain() {
            conn.cancel.cancel();
        }
        count
    }

    /// Closes only active connections for which `predicate(&ctx, current_outbound_tag)` returns `true`.
    pub fn close_matching_connections<F>(&self, mut predicate: F) -> usize
    where
        F: FnMut(&InboundContext, &str) -> bool,
    {
        let mut map = self.core.active.write();
        let to_close: Vec<String> = map
            .iter()
            .filter(|(_, conn)| predicate(&conn.context, &conn.outbound_tag))
            .map(|(id, _)| id.clone())
            .collect();
        let mut closed = 0usize;
        for id in to_close {
            if let Some(conn) = map.remove(&id) {
                conn.cancel.cancel();
                closed += 1;
            }
        }
        closed
    }

    /// Records a rejected/dropped connection attempt into a bounded ring buffer for live observability.
    pub fn record_blocked(
        &self,
        ctx: &InboundContext,
        rule: &str,
        rule_payload: &str,
        drop: bool,
    ) {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let inbound_label = if ctx.inbound.is_empty() {
            ctx.inbound_type.clone()
        } else {
            format!("{}/{}", ctx.inbound_type, ctx.inbound)
        };
        let metadata = ConnectionMetadataView {
            network: ctx.network.clone(),
            inbound_type: inbound_label,
            source_ip: ctx
                .source
                .socket_addr()
                .map(|s| s.ip().to_string())
                .unwrap_or_default(),
            destination_ip: ctx
                .destination
                .socket_addr()
                .map(|s| s.ip().to_string())
                .or_else(|| ctx.destination_addresses.first().map(ToString::to_string))
                .unwrap_or_default(),
            source_port: ctx.source.port.to_string(),
            destination_port: ctx.destination.port.to_string(),
            host: ctx.effective_domain().to_string(),
            dns_mode: if ctx.fake_ip {
                "fake-ip".into()
            } else {
                "normal".into()
            },
            process_path: ctx
                .process_info
                .as_ref()
                .map(|p| p.process_path.clone())
                .unwrap_or_default(),
        };
        let event = BlockedAttemptSnapshot {
            id: format!("blk-{}", Uuid::new_v4()),
            timestamp_ms: now_ms,
            metadata,
            rule: rule.to_string(),
            rule_payload: rule_payload.to_string(),
            reject_mode: if drop {
                "drop".to_string()
            } else {
                "default".to_string()
            },
        };
        self.core.total_blocked.fetch_add(1, Ordering::Relaxed);
        let mut ring = self.core.blocked_ring.write();
        if ring.len() >= MAX_BLOCKED_EVENTS {
            ring.pop_front();
        }
        ring.push_back(event);
    }

    pub fn blocked_snapshots(&self) -> Vec<BlockedAttemptSnapshot> {
        self.core.blocked_ring.read().iter().rev().cloned().collect()
    }

    pub fn total_blocked(&self) -> u64 {
        self.core.total_blocked.load(Ordering::Relaxed)
    }

    pub fn clear_blocked(&self) {
        self.core.blocked_ring.write().clear();
    }

    /// Exports V2Ray `StatsService` formatted counters (`inbound>>>tag>>>traffic>>>uplink`, etc.).
    pub fn v2ray_stats(&self, reset: bool) -> BTreeMap<String, u64> {
        let mut out = BTreeMap::new();
        let take = |a: &AtomicU64| {
            if reset {
                a.swap(0, Ordering::Relaxed)
            } else {
                a.load(Ordering::Relaxed)
            }
        };

        for (tag, pair) in self.core.inbound_stats.read().iter() {
            out.insert(format!("inbound>>>{tag}>>>traffic>>>uplink"), take(&pair.uplink));
            out.insert(
                format!("inbound>>>{tag}>>>traffic>>>downlink"),
                take(&pair.downlink),
            );
        }
        for (tag, pair) in self.core.outbound_stats.read().iter() {
            out.insert(
                format!("outbound>>>{tag}>>>traffic>>>uplink"),
                take(&pair.uplink),
            );
            out.insert(
                format!("outbound>>>{tag}>>>traffic>>>downlink"),
                take(&pair.downlink),
            );
        }
        for (user, pair) in self.core.user_stats.read().iter() {
            out.insert(format!("user>>>{user}>>>traffic>>>uplink"), take(&pair.uplink));
            out.insert(
                format!("user>>>{user}>>>traffic>>>downlink"),
                take(&pair.downlink),
            );
        }
        out
    }
}

impl ConnectionManagerCore {
    fn get_or_create_counter(
        map: &RwLock<HashMap<String, Arc<CounterPair>>>,
        key: &str,
    ) -> Option<Arc<CounterPair>> {
        if key.is_empty() {
            return None;
        }
        if let Some(c) = map.read().get(key).cloned() {
            return Some(c);
        }
        let mut w = map.write();
        Some(
            w.entry(key.to_string())
                .or_insert_with(|| Arc::new(CounterPair::default()))
                .clone(),
        )
    }

    fn record_upload(&self, conn: &ActiveConnection, bytes: u64) {
        if bytes == 0 {
            return;
        }
        conn.upload.fetch_add(bytes, Ordering::Relaxed);
        self.total_upload.fetch_add(bytes, Ordering::Relaxed);
        if let Some(c) = Self::get_or_create_counter(&self.inbound_stats, &conn.inbound_tag) {
            c.uplink.fetch_add(bytes, Ordering::Relaxed);
        }
        if let Some(c) = Self::get_or_create_counter(&self.outbound_stats, &conn.outbound_tag) {
            c.uplink.fetch_add(bytes, Ordering::Relaxed);
        }
        if let Some(c) = Self::get_or_create_counter(&self.user_stats, &conn.user) {
            c.uplink.fetch_add(bytes, Ordering::Relaxed);
        }
    }

    fn record_download(&self, conn: &ActiveConnection, bytes: u64) {
        if bytes == 0 {
            return;
        }
        conn.download.fetch_add(bytes, Ordering::Relaxed);
        self.total_download.fetch_add(bytes, Ordering::Relaxed);
        if let Some(c) = Self::get_or_create_counter(&self.inbound_stats, &conn.inbound_tag) {
            c.downlink.fetch_add(bytes, Ordering::Relaxed);
        }
        if let Some(c) = Self::get_or_create_counter(&self.outbound_stats, &conn.outbound_tag) {
            c.downlink.fetch_add(bytes, Ordering::Relaxed);
        }
        if let Some(c) = Self::get_or_create_counter(&self.user_stats, &conn.user) {
            c.downlink.fetch_add(bytes, Ordering::Relaxed);
        }
    }

    fn register_entry(
        &self,
        ctx: &InboundContext,
        outbound: &dyn Outbound,
    ) -> Arc<ActiveConnection> {
        let id = Uuid::new_v4().to_string();
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let inbound_label = if ctx.inbound.is_empty() {
            ctx.inbound_type.clone()
        } else {
            format!("{}/{}", ctx.inbound_type, ctx.inbound)
        };
        let mut chains = vec![outbound.tag().to_string()];
        if let Some(grp) = outbound.as_group() {
            let sel = grp.now_selected();
            if !sel.is_empty() && sel != outbound.tag() {
                chains.insert(0, sel);
            }
        }
        let metadata = ConnectionMetadataView {
            network: ctx.network.clone(),
            inbound_type: inbound_label,
            source_ip: ctx
                .source
                .socket_addr()
                .map(|s| s.ip().to_string())
                .unwrap_or_default(),
            destination_ip: ctx
                .destination
                .socket_addr()
                .map(|s| s.ip().to_string())
                .or_else(|| ctx.destination_addresses.first().map(ToString::to_string))
                .unwrap_or_default(),
            source_port: ctx.source.port.to_string(),
            destination_port: ctx.destination.port.to_string(),
            host: ctx.effective_domain().to_string(),
            dns_mode: if ctx.fake_ip {
                "fake-ip".into()
            } else {
                "normal".into()
            },
            process_path: ctx
                .process_info
                .as_ref()
                .map(|p| p.process_path.clone())
                .unwrap_or_default(),
        };
        let entry = Arc::new(ActiveConnection {
            id: id.clone(),
            metadata,
            context: ctx.clone(),
            upload: AtomicU64::new(0),
            download: AtomicU64::new(0),
            start_time_unix_ms: now_ms,
            chains,
            rule: ctx.route_rule.clone(),
            inbound_tag: ctx.inbound.clone(),
            outbound_tag: outbound.tag().to_string(),
            user: ctx.user.clone(),
            cancel: CancelToken::new(),
        });
        self.active.write().insert(id, Arc::clone(&entry));
        entry
    }
}

impl ConnectionTracker for ConnectionManager {
    fn routed_stream(
        &self,
        stream: BoxStream,
        ctx: &InboundContext,
        outbound: &dyn Outbound,
    ) -> BoxStream {
        let entry = self.core.register_entry(ctx, outbound);
        let cancel_tok = entry.cancel.clone();
        Box::new(TrackedStream {
            inner: stream,
            mgr: Arc::clone(&self.core),
            entry,
            cancel_fut: Mutex::new(Box::pin(async move {
                cancel_tok.cancelled().await;
            })),
        })
    }

    fn routed_packet_conn(
        &self,
        conn: ArcPacketConn,
        ctx: &InboundContext,
        outbound: &dyn Outbound,
    ) -> ArcPacketConn {
        let entry = self.core.register_entry(ctx, outbound);
        Arc::new(TrackedPacketConn {
            inner: conn,
            mgr: Arc::clone(&self.core),
            entry,
        })
    }
}

struct TrackedStream {
    inner: BoxStream,
    mgr: Arc<ConnectionManagerCore>,
    entry: Arc<ActiveConnection>,
    cancel_fut: Mutex<Pin<Box<dyn Future<Output = ()> + Send + 'static>>>,
}

impl Drop for TrackedStream {
    fn drop(&mut self) {
        self.mgr.active.write().remove(&self.entry.id);
    }
}

impl AsyncRead for TrackedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.entry.cancel.is_cancelled() || self.cancel_fut.lock().as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "connection closed by manager",
            )));
        }
        let before = buf.filled().len();
        let res = Pin::new(&mut *self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &res {
            let delta = buf.filled().len().saturating_sub(before) as u64;
            self.mgr.record_download(&self.entry, delta);
        }
        res
    }
}

impl AsyncWrite for TrackedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.entry.cancel.is_cancelled() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "connection closed by manager",
            )));
        }
        let res = Pin::new(&mut *self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &res {
            self.mgr.record_upload(&self.entry, *n as u64);
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.entry.cancel.is_cancelled() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "connection closed by manager",
            )));
        }
        Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.entry.cancel.is_cancelled() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "connection closed by manager",
            )));
        }
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

impl AsyncStream for TrackedStream {}

struct TrackedPacketConn {
    inner: ArcPacketConn,
    mgr: Arc<ConnectionManagerCore>,
    entry: Arc<ActiveConnection>,
}

impl Drop for TrackedPacketConn {
    fn drop(&mut self) {
        self.mgr.active.write().remove(&self.entry.id);
    }
}

#[async_trait]
impl AsyncPacketConn for TrackedPacketConn {
    async fn read_packet(&self, buf: &mut PacketBuf) -> io::Result<Socksaddr> {
        tokio::select! {
            _ = self.entry.cancel.cancelled() => {
                Err(io::Error::new(io::ErrorKind::ConnectionAborted, "packet conn closed by manager"))
            }
            res = self.inner.read_packet(buf) => {
                let addr = res?;
                self.mgr.record_download(&self.entry, buf.len() as u64);
                Ok(addr)
            }
        }
    }

    async fn write_packet(&self, packet: PacketBuf, destination: &Socksaddr) -> io::Result<()> {
        if self.entry.cancel.is_cancelled() {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "packet conn closed by manager",
            ));
        }
        let n = packet.len() as u64;
        self.inner.write_packet(packet, destination).await?;
        self.mgr.record_upload(&self.entry, n);
        Ok(())
    }

    async fn close(&self) -> io::Result<()> {
        self.mgr.active.write().remove(&self.entry.id);
        self.inner.close().await
    }

    fn local_addr(&self) -> io::Result<Socksaddr> {
        self.inner.local_addr()
    }
}
