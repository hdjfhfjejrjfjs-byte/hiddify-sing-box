#![forbid(unsafe_code)]

pub mod grpc;
pub mod mkcp;
pub mod obfs_mux;
pub mod ws_http;
pub mod xhttp;

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use async_trait::async_trait;
use sing::{
    ArcPacketConn, AsyncStream, BoxStream, BoxTlsStream, CancelToken, Dialer, Socksaddr,
    TlsClientConnector, TlsServerAcceptor,
};
use sing_box_common::adapter::OutboundManager;
use sing_box_common::dialer::build_dialer;
use sing_box_common::tls::build_client_tls;
use sing_box_option::protocol::DialerOptions;
use sing_box_option::tls::{InboundTLSOptions, OutboundTLSOptions};
use sing_box_option::transport::V2RayTransportOptions;
use sing_quic::{QuicOptions, QuicServerHandler, QuicTransportClient, QuicTransportServer};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub use grpc::{GunH2Stream, dial_grpc_gun, encode_gun_frame, serve_grpc_gun_connection, try_decode_gun_frame};
pub use mkcp::{KcpAsyncStream, dial_mkcp, serve_mkcp_packet_conn};
pub use obfs_mux::{
    SimpleObfsClientStream, SimpleObfsConfig, SimpleObfsMode, accept_simple_obfs_server,
    build_mux_client, build_mux_service,
};
pub use ws_http::{
    RawH2DataStream, WsByteStream, accept_httpupgrade, accept_websocket, dial_httpupgrade,
    dial_v2ray_http, dial_websocket, serve_v2ray_http_connection,
};
pub use xhttp::{
    XHttpServerSessions, XHttpXmuxPool, dial_xdrive, dial_xhttp, dial_xhttp_pooled,
    serve_xhttp_connection,
};

/// Adapts `sing::BoxTlsStream` into a `sing::AsyncStream`.
pub struct TlsIoAdapter(pub BoxTlsStream);

impl AsyncRead for TlsIoAdapter {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for TlsIoAdapter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.0).poll_shutdown(cx)
    }
}

impl AsyncStream for TlsIoAdapter {}

/// Inbound callback receiving each decoded V2Ray transport stream.
#[async_trait]
pub trait V2RayStreamHandler: Send + Sync + 'static {
    async fn on_stream(&self, cancel: CancelToken, stream: BoxStream, source: Socksaddr);
}

type DownloadDialerTuple = (
    Arc<dyn Dialer>,
    Socksaddr,
    Option<Arc<dyn TlsClientConnector>>,
);

/// Unified client-side V2Ray/Hiddify stream transport builder (`ws`, `http`, `httpupgrade`, `grpc`,
/// `quic`, `xhttp`, `mkcp`, `xdrive`, `raw`, or plain TCP/TLS when `transport` is `None`).
pub struct V2RayClientTransport {
    dialer: Arc<dyn Dialer>,
    dest: Socksaddr,
    default_host: String,
    tls: Option<Arc<dyn TlsClientConnector>>,
    quic_client: Option<Arc<QuicTransportClient>>,
    xhttp_download: Option<DownloadDialerTuple>,
    xhttp_xmux: Option<Arc<XHttpXmuxPool>>,
    xhttp_dl_xmux: Option<Arc<XHttpXmuxPool>>,
    options: Option<V2RayTransportOptions>,
}

impl V2RayClientTransport {
    pub fn build(
        dialer: Arc<dyn Dialer>,
        dest: Socksaddr,
        tls_opts: Option<&OutboundTLSOptions>,
        transport_opts: Option<&V2RayTransportOptions>,
        outbound_manager: Option<Arc<dyn OutboundManager>>,
    ) -> Result<Arc<Self>, String> {
        let default_host = dest.host_str();

        if let Some(V2RayTransportOptions::Quic(_)) = transport_opts {
            let sni = tls_opts
                .map(|t| t.server_name.clone())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| default_host.clone());
            let insecure = tls_opts.is_some_and(|t| t.insecure);
            let rustls_cfg = build_quic_client_rustls(insecure)?;
            let qc = QuicTransportClient::new(
                Arc::clone(&dialer),
                dest.clone(),
                sni,
                rustls_cfg,
                QuicOptions::default(),
            );
            return Ok(Arc::new(Self {
                dialer,
                dest,
                default_host,
                tls: None,
                quic_client: Some(qc),
                xhttp_download: None,
                xhttp_xmux: None,
                xhttp_dl_xmux: None,
                options: transport_opts.cloned(),
            }));
        }

        let tls = if let Some(to) = tls_opts {
            let mut patched = to.clone();
            if patched.enabled && patched.alpn.is_empty() {
                match transport_opts {
                    Some(
                        V2RayTransportOptions::Grpc(_)
                        | V2RayTransportOptions::Http(_)
                        | V2RayTransportOptions::XHttp(_)
                        | V2RayTransportOptions::XDrive(_),
                    ) => {
                        patched.alpn = vec!["h2".to_string()].into();
                    }
                    Some(
                        V2RayTransportOptions::Websocket(_)
                        | V2RayTransportOptions::HttpUpgrade(_),
                    ) => {
                        patched.alpn = vec!["http/1.1".to_string()].into();
                    }
                    _ => {}
                }
            }
            build_client_tls(&default_host, &patched)?
        } else {
            None
        };

        let xhttp_download = if let Some(V2RayTransportOptions::XHttp(xh)) = transport_opts {
            if let Some(ref dl) = xh.download {
                if !dl.server.server.is_empty() {
                    let dl_port = if dl.server.server_port == 0 {
                        dest.port
                    } else {
                        dl.server.server_port
                    };
                    let dl_dest = Socksaddr::parse(&format!("{}:{dl_port}", dl.server.server));
                    let dl_dial_opts = DialerOptions {
                        detour: dl.detour.clone(),
                        ..Default::default()
                    };
                    let dl_dialer = build_dialer(&dl_dial_opts, outbound_manager, None)?;
                    let dl_tls = if let Some(ref dt) = dl.tls {
                        let mut patched = dt.clone();
                        if patched.enabled && patched.alpn.is_empty() {
                            patched.alpn = vec!["h2".to_string()].into();
                        }
                        build_client_tls(&dl.server.server, &patched)?
                    } else {
                        None
                    };
                    Some((dl_dialer, dl_dest, dl_tls))
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };

        let (xhttp_xmux, xhttp_dl_xmux) =
            if let Some(V2RayTransportOptions::XHttp(xh)) = transport_opts {
                let main_pool = XHttpXmuxPool::new(xh.base.xmux.as_ref());
                let dl_pool = xh
                    .download
                    .as_ref()
                    .map(|dl| XHttpXmuxPool::new(dl.base.xmux.as_ref()));
                (Some(main_pool), dl_pool)
            } else {
                (None, None)
            };

        Ok(Arc::new(Self {
            dialer,
            dest,
            default_host,
            tls,
            quic_client: None,
            xhttp_download,
            xhttp_xmux,
            xhttp_dl_xmux,
            options: transport_opts.cloned(),
        }))
    }

    pub async fn open_stream(&self, cancel: &CancelToken) -> io::Result<BoxStream> {
        match &self.options {
            None | Some(V2RayTransportOptions::Raw(_)) => {
                let tcp = self.dialer.dial_stream(cancel, &self.dest).await?;
                if let Some(ref tls) = self.tls {
                    let s = tls.connect(cancel, tcp).await?;
                    Ok(Box::new(TlsIoAdapter(s)))
                } else {
                    Ok(tcp)
                }
            }
            Some(V2RayTransportOptions::Websocket(ws)) => {
                dial_websocket(
                    cancel,
                    &self.dialer,
                    &self.dest,
                    self.tls.as_ref(),
                    &self.default_host,
                    ws,
                )
                .await
            }
            Some(V2RayTransportOptions::HttpUpgrade(hu)) => {
                dial_httpupgrade(
                    cancel,
                    &self.dialer,
                    &self.dest,
                    self.tls.as_ref(),
                    &self.default_host,
                    hu,
                )
                .await
            }
            Some(V2RayTransportOptions::Http(h)) => {
                dial_v2ray_http(
                    cancel,
                    &self.dialer,
                    &self.dest,
                    self.tls.as_ref(),
                    &self.default_host,
                    h,
                )
                .await
            }
            Some(V2RayTransportOptions::Grpc(g)) => {
                dial_grpc_gun(
                    cancel,
                    &self.dialer,
                    &self.dest,
                    self.tls.as_ref(),
                    &self.default_host,
                    g,
                )
                .await
            }
            Some(V2RayTransportOptions::Quic(_)) => {
                let qc = self.quic_client.as_ref().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::NotConnected, "QUIC client uninitialized")
                })?;
                qc.open_stream(cancel).await
            }
            Some(V2RayTransportOptions::Kcp(kcp)) => {
                dial_mkcp(cancel, &self.dialer, &self.dest, kcp).await
            }
            Some(V2RayTransportOptions::XHttp(xh)) => {
                dial_xhttp_pooled(
                    cancel,
                    &self.dialer,
                    &self.dest,
                    self.tls.as_ref(),
                    self.xhttp_download.as_ref(),
                    &self.default_host,
                    xh,
                    self.xhttp_xmux.as_ref(),
                    self.xhttp_dl_xmux.as_ref(),
                )
                .await
            }
            Some(V2RayTransportOptions::XDrive(xd)) => {
                dial_xdrive(
                    cancel,
                    &self.dialer,
                    &self.dest,
                    self.tls.as_ref(),
                    &self.default_host,
                    xd,
                )
                .await
            }
        }
    }

    pub async fn close(&self) {
        if let Some(ref qc) = self.quic_client {
            qc.close().await;
        }
        if let Some(ref pool) = self.xhttp_xmux {
            pool.clear();
        }
        if let Some(ref dl_pool) = self.xhttp_dl_xmux {
            dl_pool.clear();
        }
    }
}

/// Unified server-side V2Ray/Hiddify stream transport dispatcher.
pub struct V2RayServerTransport {
    tls: Option<Arc<dyn TlsServerAcceptor>>,
    inbound_tls_opts: Option<InboundTLSOptions>,
    options: Option<V2RayTransportOptions>,
    xhttp_sessions: Arc<XHttpServerSessions>,
    handler: Arc<dyn V2RayStreamHandler>,
}

impl V2RayServerTransport {
    pub fn new(
        tls: Option<Arc<dyn TlsServerAcceptor>>,
        inbound_tls_opts: Option<InboundTLSOptions>,
        options: Option<V2RayTransportOptions>,
        handler: Arc<dyn V2RayStreamHandler>,
    ) -> Arc<Self> {
        Arc::new(Self {
            tls,
            inbound_tls_opts,
            options,
            xhttp_sessions: XHttpServerSessions::new(),
            handler,
        })
    }

    pub fn uses_packet_listener(&self) -> bool {
        matches!(
            self.options,
            Some(V2RayTransportOptions::Quic(_) | V2RayTransportOptions::Kcp(_))
        )
    }

    pub fn serve_packet_listener(
        self: &Arc<Self>,
        cancel: CancelToken,
        pconn: ArcPacketConn,
    ) -> io::Result<()> {
        match &self.options {
            Some(V2RayTransportOptions::Kcp(kcp)) => {
                serve_mkcp_packet_conn(cancel, pconn, kcp.clone(), Arc::clone(&self.handler));
                Ok(())
            }
            Some(V2RayTransportOptions::Quic(_)) => {
                let tls_opts = self.inbound_tls_opts.as_ref().ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "QUIC server transport requires inbound TLS certificate/key",
                    )
                })?;
                let rustls_srv = build_quic_server_rustls(tls_opts)?;
                let bridge = Arc::new(QuicHandlerBridge(Arc::clone(&self.handler)));
                let qs = QuicTransportServer::new(
                    &cancel,
                    rustls_srv,
                    QuicOptions::default(),
                    bridge,
                );
                qs.start(pconn)
            }
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "transport does not use a UDP packet listener",
            )),
        }
    }

    pub async fn handle_tcp_connection(
        self: &Arc<Self>,
        cancel: CancelToken,
        raw_stream: BoxStream,
        source: Socksaddr,
    ) -> io::Result<()> {
        let stream: BoxStream = if let Some(ref tls) = self.tls {
            let s = tls.accept(&cancel, raw_stream).await?;
            Box::new(TlsIoAdapter(s))
        } else {
            raw_stream
        };

        match &self.options {
            None | Some(V2RayTransportOptions::Raw(_)) => {
                self.handler.on_stream(cancel, stream, source).await;
                Ok(())
            }
            Some(V2RayTransportOptions::Websocket(ws)) => {
                let ws_stream = accept_websocket(stream, ws).await?;
                self.handler.on_stream(cancel, ws_stream, source).await;
                Ok(())
            }
            Some(V2RayTransportOptions::HttpUpgrade(hu)) => {
                let up_stream = accept_httpupgrade(&cancel, stream, hu).await?;
                self.handler.on_stream(cancel, up_stream, source).await;
                Ok(())
            }
            Some(V2RayTransportOptions::Http(h)) => {
                serve_v2ray_http_connection(
                    cancel,
                    stream,
                    source,
                    h.clone(),
                    Arc::clone(&self.handler),
                )
                .await
            }
            Some(V2RayTransportOptions::Grpc(g)) => {
                serve_grpc_gun_connection(
                    cancel,
                    stream,
                    source,
                    g.clone(),
                    Arc::clone(&self.handler),
                )
                .await
            }
            Some(V2RayTransportOptions::XHttp(xh)) => {
                serve_xhttp_connection(
                    cancel,
                    stream,
                    source,
                    (**xh).clone(),
                    Arc::clone(&self.xhttp_sessions),
                    Arc::clone(&self.handler),
                )
                .await
            }
            Some(V2RayTransportOptions::XDrive(xd)) => {
                let mut mapped = sing_box_option::transport::V2RayXHTTPOptions {
                    mode: "packet-up".into(),
                    base: sing_box_option::transport::V2RayXHTTPBaseOptions {
                        path: if xd.remote_folder.is_empty() {
                            "/xdrive/".into()
                        } else {
                            xd.remote_folder.clone()
                        },
                        ..Default::default()
                    },
                    download: None,
                };
                let _ = mapped.base.validate_and_normalize("packet-up");
                serve_xhttp_connection(
                    cancel,
                    stream,
                    source,
                    mapped,
                    Arc::clone(&self.xhttp_sessions),
                    Arc::clone(&self.handler),
                )
                .await
            }
            Some(V2RayTransportOptions::Quic(_) | V2RayTransportOptions::Kcp(_)) => {
                Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "UDP-based transport cannot accept a TCP stream",
                ))
            }
        }
    }
}

struct QuicHandlerBridge(Arc<dyn V2RayStreamHandler>);

#[async_trait]
impl QuicServerHandler<()> for QuicHandlerBridge {
    async fn on_tcp_stream(
        &self,
        cancel: CancelToken,
        stream: BoxStream,
        source: Socksaddr,
        _destination: Socksaddr,
        _auth: Option<()>,
    ) -> io::Result<()> {
        self.0.on_stream(cancel, stream, source).await;
        Ok(())
    }

    async fn on_udp_session(
        &self,
        _cancel: CancelToken,
        conn: ArcPacketConn,
        _source: Socksaddr,
        _destination: Socksaddr,
        _auth: Option<()>,
    ) {
        let _ = conn.close().await;
    }
}

fn build_quic_client_rustls(insecure: bool) -> Result<rustls::ClientConfig, String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    sing::populate_rustls_root_store(&mut roots).map_err(|e| e.to_string())?;
    if insecure {
        #[derive(Debug)]
        struct InsecureVerifier;
        impl rustls::client::danger::ServerCertVerifier for InsecureVerifier {
            fn verify_server_cert(
                &self,
                _e: &rustls::pki_types::CertificateDer<'_>,
                _i: &[rustls::pki_types::CertificateDer<'_>],
                _s: &rustls::pki_types::ServerName<'_>,
                _o: &[u8],
                _n: rustls::pki_types::UnixTime,
            ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
                Ok(rustls::client::danger::ServerCertVerified::assertion())
            }
            fn verify_tls12_signature(
                &self,
                _m: &[u8],
                _c: &rustls::pki_types::CertificateDer<'_>,
                _d: &rustls::DigitallySignedStruct,
            ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
                Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
            }
            fn verify_tls13_signature(
                &self,
                _m: &[u8],
                _c: &rustls::pki_types::CertificateDer<'_>,
                _d: &rustls::DigitallySignedStruct,
            ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
                Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
            }
            fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
                rustls::crypto::ring::default_provider()
                    .signature_verification_algorithms
                    .supported_schemes()
            }
        }
        Ok(rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| e.to_string())?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureVerifier))
            .with_no_client_auth())
    } else {
        Ok(rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| e.to_string())?
            .with_root_certificates(roots)
            .with_no_client_auth())
    }
}

fn build_quic_server_rustls(opts: &InboundTLSOptions) -> io::Result<rustls::ServerConfig> {
    let cert_pem = if !opts.certificate.is_empty() {
        opts.certificate.join("\n")
    } else if !opts.certificate_path.is_empty() {
        std::fs::read_to_string(&opts.certificate_path)?
    } else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "missing certificate for QUIC server",
        ));
    };
    let key_pem = if !opts.key.is_empty() {
        opts.key.join("\n")
    } else if !opts.key_path.is_empty() {
        std::fs::read_to_string(&opts.key_path)?
    } else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "missing private key for QUIC server",
        ));
    };
    let mut cert_rd = std::io::BufReader::new(cert_pem.as_bytes());
    let certs: Vec<rustls::pki_types::CertificateDer<'static>> =
        rustls_pemfile::certs(&mut cert_rd).collect::<Result<Vec<_>, _>>()?;
    let mut key_rd = std::io::BufReader::new(key_pem.as_bytes());
    let key = rustls_pemfile::private_key(&mut key_rd)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no PEM private key found"))?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| io::Error::other(e.to_string()))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| io::Error::other(e.to_string()))
}

#[cfg(test)]
mod tests {
    use sing::SystemDialer;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, UdpSocket};

    use super::*;

    struct EchoStreamHandler;

    #[async_trait]
    impl V2RayStreamHandler for EchoStreamHandler {
        async fn on_stream(&self, _cancel: CancelToken, mut stream: BoxStream, _source: Socksaddr) {
            let mut buf = [0u8; 4096];
            loop {
                match stream.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if stream.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                        let _ = stream.flush().await;
                    }
                }
            }
            let _ = stream.shutdown().await;
        }
    }

    async fn run_tcp_transport_roundtrip(opts: V2RayTransportOptions) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv_transport = V2RayServerTransport::new(
            None,
            None,
            Some(opts.clone()),
            Arc::new(EchoStreamHandler),
        );
        let cancel = CancelToken::new();
        let srv_tok = cancel.child();
        tokio::spawn(async move {
            while let Ok((tcp, peer)) = listener.accept().await {
                let st = Arc::clone(&srv_transport);
                let ct = srv_tok.child();
                tokio::spawn(async move {
                    let _ = st
                        .handle_tcp_connection(
                            ct,
                            Box::new(tcp),
                            Socksaddr::from_socket_addr(peer),
                        )
                        .await;
                });
            }
        });

        let dialer: Arc<dyn Dialer> = Arc::new(SystemDialer::new());
        let cli_transport = V2RayClientTransport::build(
            dialer,
            Socksaddr::from_socket_addr(addr),
            None,
            Some(&opts),
            None,
        )
        .unwrap();

        let mut s = cli_transport.open_stream(&cancel).await.unwrap();
        let msg = b"pure-rust-transport-echo-payload";
        s.write_all(msg).await.unwrap();
        s.flush().await.unwrap();
        let mut echoed = vec![0u8; msg.len()];
        s.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, msg);
        cancel.cancel();
    }

    #[tokio::test]
    async fn test_h_ws_httpupgrade_http2_grpc_and_xhttp_modes() {
        // 1. WebSocket
        run_tcp_transport_roundtrip(V2RayTransportOptions::Websocket(
            sing_box_option::transport::V2RayWebsocketOptions {
                path: "/ws-test".into(),
                ..Default::default()
            },
        ))
        .await;

        // 2. HTTPUpgrade
        run_tcp_transport_roundtrip(V2RayTransportOptions::HttpUpgrade(
            sing_box_option::transport::V2RayHTTPUpgradeOptions {
                host: "example.com".into(),
                path: "/upgrade".into(),
                ..Default::default()
            },
        ))
        .await;

        // 3. V2Ray HTTP/2
        run_tcp_transport_roundtrip(V2RayTransportOptions::Http(
            sing_box_option::transport::V2RayHTTPOptions {
                path: "/h2".into(),
                ..Default::default()
            },
        ))
        .await;

        // 4. V2Ray gRPC GunService
        run_tcp_transport_roundtrip(V2RayTransportOptions::Grpc(
            sing_box_option::transport::V2RayGRPCOptions {
                service_name: "CustomGun".into(),
                ..Default::default()
            },
        ))
        .await;

        // 5. XHTTP (`stream-one`, `stream-up`, and `packet-up` with `tokenish` padding!)
        for mode in ["stream-one", "stream-up", "packet-up"] {
            let xh: V2RayTransportOptions = serde_json::from_str(&format!(
                r#"{{
                    "type": "xhttp",
                    "mode": "{mode}",
                    "path": "/xhttp-test",
                    "x_padding_obfs_mode": true,
                    "x_padding_placement": "header",
                    "x_padding_method": "tokenish"
                }}"#
            ))
            .unwrap();
            run_tcp_transport_roundtrip(xh).await;
        }
    }

    #[tokio::test]
    async fn test_h_mkcp_and_simple_obfs_roundtrip() {
        // 1. mKCP over real loopback UDP
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = udp.local_addr().unwrap();
        let pconn: ArcPacketConn = Arc::new(udp);
        let cancel = CancelToken::new();
        serve_mkcp_packet_conn(
            cancel.child(),
            pconn,
            sing_box_option::transport::V2RayKCPOptions::default(),
            Arc::new(EchoStreamHandler),
        );
        let dialer: Arc<dyn Dialer> = Arc::new(SystemDialer::new());
        let mut kcp_cli = dial_mkcp(
            &cancel,
            &dialer,
            &Socksaddr::from_socket_addr(addr),
            &sing_box_option::transport::V2RayKCPOptions::default(),
        )
        .await
        .unwrap();
        kcp_cli.write_all(b"mkcp-hello-rust").await.unwrap();
        let mut reply = [0u8; 15];
        kcp_cli.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"mkcp-hello-rust");
        cancel.cancel();

        // 2. Simple-Obfs (`http` and `tls` modes)
        for mode_str in ["obfs=http;obfs-host=www.bing.com", "obfs=tls;obfs-host=www.bing.com"] {
            let cfg = SimpleObfsConfig::parse_plugin_opts(mode_str, 443).unwrap();
            let srv_mode = cfg.mode;
            let (cli_raw, srv_raw) = tokio::io::duplex(16384);
            let tok = CancelToken::new();
            let srv_task = tokio::spawn(async move {
                let mut srv_s =
                    accept_simple_obfs_server(&tok, Box::new(srv_raw), srv_mode, &[])
                        .await
                        .unwrap();
                let mut b = [0u8; 12];
                srv_s.read_exact(&mut b).await.unwrap();
                srv_s.write_all(&b).await.unwrap();
                srv_s.flush().await.unwrap();
            });
            let mut cli_s = SimpleObfsClientStream::new(Box::new(cli_raw), cfg);
            cli_s.write_all(b"obfs-payload").await.unwrap();
            cli_s.flush().await.unwrap();
            let mut echoed = [0u8; 12];
            cli_s.read_exact(&mut echoed).await.unwrap();
            assert_eq!(&echoed, b"obfs-payload");
            srv_task.await.unwrap();
        }
    }

    #[tokio::test]
    async fn test_xhttp_default_shares_three_http_connections() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let xh: V2RayTransportOptions = serde_json::from_str(
            r#"{"type":"xhttp","mode":"stream-one","path":"/pool-test"}"#,
        )
        .unwrap();
        let srv_transport = V2RayServerTransport::new(
            None,
            None,
            Some(xh.clone()),
            Arc::new(EchoStreamHandler),
        );
        let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let accepted_srv = Arc::clone(&accepted);
        let cancel = CancelToken::new();
        let srv_tok = cancel.child();
        tokio::spawn(async move {
            while let Ok((tcp, peer)) = listener.accept().await {
                accepted_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let st = Arc::clone(&srv_transport);
                let ct = srv_tok.child();
                tokio::spawn(async move {
                    let _ = st
                        .handle_tcp_connection(
                            ct,
                            Box::new(tcp),
                            Socksaddr::from_socket_addr(peer),
                        )
                        .await;
                });
            }
        });

        let dialer: Arc<dyn Dialer> = Arc::new(SystemDialer::new());
        let cli_transport = V2RayClientTransport::build(
            dialer,
            Socksaddr::from_socket_addr(addr),
            None,
            Some(&xh),
            None,
        )
        .unwrap();

        // Keep 9 concurrent streams open simultaneously: default xmux must share 3 TCP/H2 connections!
        let mut streams = Vec::new();
        for i in 0..9u8 {
            let mut s = cli_transport.open_stream(&cancel).await.unwrap();
            s.write_all(&[b'A' + i; 16]).await.unwrap();
            s.flush().await.unwrap();
            let mut echoed = [0u8; 16];
            s.read_exact(&mut echoed).await.unwrap();
            assert_eq!(echoed, [b'A' + i; 16]);
            streams.push(s);
        }
        assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 3);
        drop(streams);
        cancel.cancel();
    }
}
