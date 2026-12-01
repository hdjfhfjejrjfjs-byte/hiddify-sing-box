//! Async mKCP reliable UDP stream transport (`mkcp` / `kcp`) backed by `hiddify-kcp`.

use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::{Buf, BytesMut};
use hiddify_kcp::{
    CMD_TERMINATE, DATA_SEGMENT_OVERHEAD, KcpRecvState, KcpSendState, ParsedSegment,
    parse_segment, serialize_cmd_segment,
};
use parking_lot::Mutex;
use rand::Rng;
use sing::{ArcPacketConn, AsyncStream, BoxStream, CancelToken, Dialer, PacketBuf, Socksaddr};
use sing_box_option::transport::V2RayKCPOptions;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;

use crate::V2RayStreamHandler;

#[derive(Debug, Clone, Copy)]
struct KcpParams {
    mtu: usize,
    tti_ms: u64,
    snd_wnd: u32,
    rcv_wnd: u32,
}

impl KcpParams {
    fn from_options(opts: &V2RayKCPOptions) -> Self {
        let mtu = if opts.mtu == 0 {
            1350
        } else {
            (opts.mtu as usize).clamp(576, 1500)
        };
        let tti_ms = if opts.tti == 0 {
            50
        } else {
            u64::from(opts.tti).clamp(10, 200)
        };
        let snd_wnd = if opts.max_sending_window == 0 {
            128
        } else {
            opts.max_sending_window.max(32)
        };
        Self {
            mtu,
            tti_ms,
            snd_wnd,
            rcv_wnd: snd_wnd.max(256),
        }
    }
}

pub struct KcpAsyncStream {
    tx: mpsc::Sender<Vec<u8>>,
    rx: mpsc::Receiver<Vec<u8>>,
    rx_buf: BytesMut,
    max_chunk: usize,
    cancel: CancelToken,
    eof: bool,
}

impl AsyncRead for KcpAsyncStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if !self.rx_buf.is_empty() {
                let n = self.rx_buf.len().min(buf.remaining());
                buf.put_slice(&self.rx_buf[..n]);
                self.rx_buf.advance(n);
                return Poll::Ready(Ok(()));
            }
            if self.eof {
                return Poll::Ready(Ok(()));
            }
            match self.rx.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    self.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(chunk)) => {
                    if !chunk.is_empty() {
                        self.rx_buf.extend_from_slice(&chunk);
                    }
                }
            }
        }
    }
}

impl AsyncWrite for KcpAsyncStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take = buf.len().min(self.max_chunk);
        match self.tx.try_send(buf[..take].to_vec()) {
            Ok(()) => Poll::Ready(Ok(take)),
            Err(mpsc::error::TrySendError::Full(_)) => {
                Poll::Ready(Err(io::Error::new(io::ErrorKind::WouldBlock, "mKCP send window full")))
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "mKCP closed")))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.cancel.cancel();
        Poll::Ready(Ok(()))
    }
}

impl Drop for KcpAsyncStream {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl AsyncStream for KcpAsyncStream {}

fn spawn_kcp_session(
    cancel: CancelToken,
    pconn: ArcPacketConn,
    peer: Socksaddr,
    conv: u16,
    params: KcpParams,
    mut net_rx: mpsc::Receiver<Vec<u8>>,
) -> BoxStream {
    let max_payload = params.mtu.saturating_sub(DATA_SEGMENT_OVERHEAD).max(256);
    let (app_tx, mut app_rx) = mpsc::channel::<Vec<u8>>(512);
    let (read_tx, read_rx) = mpsc::channel::<Vec<u8>>(512);
    let sess_cancel = cancel.child();
    let loop_cancel = sess_cancel.clone();

    tokio::spawn(async move {
        let start = Instant::now();
        let mut sender = KcpSendState::new(params.snd_wnd, params.snd_wnd * 2, 1);
        let mut receiver = KcpRecvState::new(params.rcv_wnd, params.mtu as u32);
        let mut rto_ms: u32 = 100;
        let mut pending_app: Option<Vec<u8>> = None;
        let mut ticker = tokio::time::interval(Duration::from_millis(params.tti_ms));

        loop {
            let now_ms = start.elapsed().as_millis() as u32;
            if let Some(chunk) = pending_app.take() {
                if !sender.push(chunk.clone()) {
                    pending_app = Some(chunk);
                }
            }
            while pending_app.is_none() {
                match app_rx.try_recv() {
                    Ok(chunk) => {
                        if !sender.push(chunk.clone()) {
                            pending_app = Some(chunk);
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }

            // Pack outgoing data + ack segments into UDP datagrams up to `params.mtu`
            let mut segments = sender.flush(now_ms, rto_ms, conv, 0).segments;
            if receiver.update_necessary() {
                segments.extend(receiver.flush_acks(now_ms, rto_ms, conv, 0));
            }
            send_packed_datagrams(&pconn, &peer, params.mtu, &segments).await;

            tokio::select! {
                _ = loop_cancel.cancelled() => {
                    let mut term = [0u8; 16];
                    serialize_cmd_segment(&mut term, conv, CMD_TERMINATE, 0, 0, 0, rto_ms);
                    let _ = pconn
                        .write_packet(PacketBuf::from_slice_with_headroom(0, &term, 0), &peer)
                        .await;
                    break;
                }
                _ = ticker.tick() => {}
                maybe_app = app_rx.recv(), if pending_app.is_none() => {
                    match maybe_app {
                        Some(c) => pending_app = Some(c),
                        None => break,
                    }
                }
                maybe_pkt = net_rx.recv() => {
                    let Some(pkt) = maybe_pkt else { break };
                    let recv_ms = start.elapsed().as_millis() as u32;
                    let mut slice = pkt.as_slice();
                    let mut terminated = false;
                    while let Some((seg, used)) = parse_segment(slice) {
                        slice = &slice[used..];
                        match seg {
                            ParsedSegment::Data {
                                conv: c,
                                timestamp,
                                number,
                                sending_next,
                                payload,
                                ..
                            } if c == conv => {
                                receiver.process_segment(number, timestamp, sending_next, payload);
                            }
                            ParsedSegment::Ack {
                                conv: c,
                                receiving_window,
                                receiving_next,
                                timestamp,
                                numbers,
                                ..
                            } if c == conv => {
                                if let Some(sample_rtt) = sender.process_ack_segment(
                                    recv_ms,
                                    receiving_window,
                                    receiving_next,
                                    timestamp,
                                    &numbers,
                                    rto_ms,
                                ) {
                                    rto_ms = sample_rtt.clamp(30, 2000);
                                }
                            }
                            ParsedSegment::Cmd { conv: c, cmd, .. }
                                if c == conv && cmd == CMD_TERMINATE =>
                            {
                                terminated = true;
                                break;
                            }
                            _ => {}
                        }
                    }
                    for ready in receiver.drain_ready_chunks() {
                        if read_tx.send(ready).await.is_err() {
                            terminated = true;
                            break;
                        }
                    }
                    if terminated {
                        break;
                    }
                }
            }
        }
    });

    Box::new(KcpAsyncStream {
        tx: app_tx,
        rx: read_rx,
        rx_buf: BytesMut::with_capacity(8192),
        max_chunk: max_payload,
        cancel: sess_cancel,
        eof: false,
    })
}

async fn send_packed_datagrams(
    pconn: &ArcPacketConn,
    peer: &Socksaddr,
    mtu: usize,
    segments: &[Vec<u8>],
) {
    if segments.is_empty() {
        return;
    }
    let mut batch = Vec::with_capacity(mtu);
    for seg in segments {
        if !batch.is_empty() && batch.len() + seg.len() > mtu {
            let _ = pconn
                .write_packet(PacketBuf::from_slice_with_headroom(0, &batch, 0), peer)
                .await;
            batch.clear();
        }
        batch.extend_from_slice(seg);
    }
    if !batch.is_empty() {
        let _ = pconn
            .write_packet(PacketBuf::from_slice_with_headroom(0, &batch, 0), peer)
            .await;
    }
}

pub async fn dial_mkcp(
    cancel: &CancelToken,
    dialer: &Arc<dyn Dialer>,
    dest: &Socksaddr,
    opts: &V2RayKCPOptions,
) -> io::Result<BoxStream> {
    let pconn = dialer.listen_packet(cancel, dest).await?;
    let conv: u16 = rand::thread_rng().r#gen::<u16>().max(1);
    let params = KcpParams::from_options(opts);
    let (net_tx, net_rx) = mpsc::channel::<Vec<u8>>(512);
    let reader_conn = Arc::clone(&pconn);
    let reader_tok = cancel.child();
    tokio::spawn(async move {
        let mut buf = PacketBuf::with_size(65535);
        loop {
            buf.reset();
            let res = tokio::select! {
                _ = reader_tok.cancelled() => break,
                r = reader_conn.read_packet(&mut buf) => r,
            };
            let Ok(_) = res else { break };
            if net_tx.send(buf.bytes().to_vec()).await.is_err() {
                break;
            }
        }
        let _ = reader_conn.close().await;
    });

    Ok(spawn_kcp_session(
        cancel.child(),
        pconn,
        dest.clone(),
        conv,
        params,
        net_rx,
    ))
}

type KcpSessionMap = HashMap<(String, u16), mpsc::Sender<Vec<u8>>>;

pub fn serve_mkcp_packet_conn(
    cancel: CancelToken,
    pconn: ArcPacketConn,
    opts: V2RayKCPOptions,
    handler: Arc<dyn V2RayStreamHandler>,
) {
    let params = KcpParams::from_options(&opts);
    let sessions: Arc<Mutex<KcpSessionMap>> = Arc::new(Mutex::new(HashMap::new()));

    tokio::spawn(async move {
        let mut buf = PacketBuf::with_size(65535);
        loop {
            buf.reset();
            let res = tokio::select! {
                _ = cancel.cancelled() => break,
                r = pconn.read_packet(&mut buf) => r,
            };
            let Ok(peer) = res else { break };
            let data = buf.bytes();
            if data.len() < 4 {
                continue;
            }
            let conv = u16::from_be_bytes([data[0], data[1]]);
            let key = (peer.to_string(), conv);

            let tx = {
                let mut map = sessions.lock();
                if let Some(existing) = map.get(&key) {
                    if !existing.is_closed() {
                        Some(existing.clone())
                    } else {
                        map.remove(&key);
                        None
                    }
                } else {
                    None
                }
            };

            let tx = match tx {
                Some(t) => t,
                None => {
                    let (new_tx, new_rx) = mpsc::channel::<Vec<u8>>(512);
                    sessions.lock().insert(key, new_tx.clone());
                    let stream = spawn_kcp_session(
                        cancel.child(),
                        Arc::clone(&pconn),
                        peer.clone(),
                        conv,
                        params,
                        new_rx,
                    );
                    let h = Arc::clone(&handler);
                    let child = cancel.child();
                    tokio::spawn(async move {
                        h.on_stream(child, stream, peer).await;
                    });
                    new_tx
                }
            };
            let _ = tx.send(data.to_vec()).await;
        }
    });
}
