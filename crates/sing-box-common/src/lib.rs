#![forbid(unsafe_code)]

pub mod adapter;
pub mod dialer;
pub mod log;
pub mod monitoring;
pub mod secret;
pub mod smart_pool;
pub mod sunset;
pub mod tls;

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::net::SocketAddr;
    use std::sync::Arc;

    use base64::Engine as _;
    use sing::{CancelToken, PacketBuf, Socksaddr};
    use sing_box_option::KeepTopOptions;
    use sing_box_option::tls::{
        InboundRealityHandshakeOptions, InboundRealityOptions, InboundTLSOptions,
        OutboundRealityOptions, OutboundTLSOptions, OutboundUTLSOptions, TLSFragmentOptions,
    };
    use sing_box_option::transport::{FinalMaskItem, FinalMaskOptions};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream, UdpSocket};

    use crate::adapter::{ProxyStatus, StatusTracker};
    use crate::dialer::{
        FinalMaskChain, accept_proxy_protocol, write_proxy_protocol_header,
    };
    use crate::log::{LogLevel, ObservableLogFactory};
    use crate::monitoring::{KeepTopController, URLTestHistory, extract_country_from_tag};
    use crate::tls::{build_client_tls, build_server_tls};

    #[test]
    fn test_h_status_tracker_and_observable_logger() {
        let tracker = StatusTracker::new();
        assert_eq!(tracker.status(false), ProxyStatus::Connecting);
        assert_eq!(tracker.status(true), ProxyStatus::Ready);
        assert_eq!(tracker.status(false), ProxyStatus::Reconnecting);
        tracker.set_override(Some(ProxyStatus::Searching));
        assert!(tracker.status(false).is_warming());

        let fac = ObservableLogFactory::new_in_memory(LogLevel::Info);
        let mut sub = fac.subscribe();
        let logger = fac.logger("vless-out");
        logger.debug("ignored at info");
        logger.info("connected");
        let recv = sub.try_recv().unwrap();
        assert_eq!(recv.tag, "vless-out");
        assert_eq!(recv.message, "connected");

        // Dynamic hot-reload log level update
        fac.set_level_str("debug").unwrap();
        logger.debug("now visible");
        assert_eq!(sub.try_recv().unwrap().message, "now visible");
    }

    #[tokio::test]
    async fn test_h_proxy_protocol_v1_v2_and_accept_no_header() {
        for ver in [1u8, 2u8] {
            let (mut cli, srv) = tokio::io::duplex(1024);
            let src: SocketAddr = "203.0.113.7:54321".parse().unwrap();
            let dst: SocketAddr = "198.51.100.9:443".parse().unwrap();
            tokio::spawn(async move {
                write_proxy_protocol_header(&mut cli, ver, src, dst)
                    .await
                    .unwrap();
                cli.write_all(b"hello").await.unwrap();
            });
            let (mut accepted, meta) = accept_proxy_protocol(Box::new(srv), false).await.unwrap();
            let (got_src, got_dst) = meta.expect("PROXY metadata");
            assert_eq!(got_src.socket_addr(), Some(src));
            assert_eq!(got_dst.socket_addr(), Some(dst));
            let mut payload = [0u8; 5];
            accepted.read_exact(&mut payload).await.unwrap();
            assert_eq!(&payload, b"hello");
        }

        // `accept_no_header = true` preserves non-PROXY bytes cleanly
        let (mut cli, srv) = tokio::io::duplex(1024);
        tokio::spawn(async move {
            cli.write_all(b"raw-http-get").await.unwrap();
        });
        let (mut accepted, meta) = accept_proxy_protocol(Box::new(srv), true).await.unwrap();
        assert!(meta.is_none());
        let mut buf = [0u8; 12];
        accepted.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"raw-http-get");
    }

    #[tokio::test]
    async fn test_h_finalmask_tcp_and_udp_roundtrip() {
        let fm = FinalMaskOptions {
            tcp: vec![
                FinalMaskItem {
                    mask_type: "header-custom".into(),
                    settings: Some(serde_json::json!({"client": "deadbeef"})),
                },
                FinalMaskItem {
                    mask_type: "xmc".into(),
                    settings: Some(serde_json::json!({"key": "secret-mask"})),
                },
            ],
            udp: vec![FinalMaskItem {
                mask_type: "salamander".into(),
                settings: Some(serde_json::json!({"password": "udp-secret"})),
            }],
            quic_params: None,
        };
        let frag = TLSFragmentOptions {
            enabled: true,
            size: "4-8".into(),
            sleep: "0".into(),
            ..Default::default()
        };
        let chain = FinalMaskChain::from_options(Some(&fm), &frag).unwrap();

        let server_fm = FinalMaskOptions {
            tcp: vec![
                FinalMaskItem {
                    mask_type: "header-custom".into(),
                    settings: Some(serde_json::json!({"server": "deadbeef"})),
                },
                FinalMaskItem {
                    mask_type: "xmc".into(),
                    settings: Some(serde_json::json!({"key": "secret-mask"})),
                },
            ],
            udp: fm.udp.clone(),
            quic_params: None,
        };
        let server_chain =
            FinalMaskChain::from_options(Some(&server_fm), &TLSFragmentOptions::default()).unwrap();

        let (c_raw, s_raw) = tokio::io::duplex(4096);
        let mut c_masked = chain.wrap_stream(Box::new(c_raw));
        let mut s_masked = server_chain.wrap_stream(Box::new(s_raw));

        tokio::spawn(async move {
            c_masked.write_all(b"masked-stream-payload").await.unwrap();
        });
        let mut recv = [0u8; 21];
        s_masked.read_exact(&mut recv).await.unwrap();
        assert_eq!(&recv, b"masked-stream-payload");

        // UDP Salamander roundtrip
        let u1 = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let u2 = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let u2_addr = Socksaddr::from_socket_addr(u2.local_addr().unwrap());
        let p1 = chain.wrap_packet_conn(u1);
        let p2 = server_chain.wrap_packet_conn(u2);

        p1.write_packet(
            PacketBuf::from_slice_with_headroom(0, b"udp-datagram", 0),
            &u2_addr,
        )
        .await
        .unwrap();
        let mut pbuf = PacketBuf::with_size(2048);
        p2.read_packet(&mut pbuf).await.unwrap();
        assert_eq!(pbuf.bytes(), b"udp-datagram");
    }

    #[tokio::test]
    async fn test_h_reality_client_and_server_handshake_and_fallback() {
        let sk_bytes = [0x42u8; 32];
        let sk = x25519_dalek::StaticSecret::from(sk_bytes);
        let pk = x25519_dalek::PublicKey::from(&sk);
        let sk_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sk_bytes);
        let pk_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(pk.as_bytes());

        // Start a mock decoy HTTP fallback server
        let decoy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let decoy_addr = decoy_listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = decoy_listener.accept().await {
                let mut b = [0u8; 64];
                let n = s.read(&mut b).await.unwrap_or(0);
                if n > 0 {
                    let _ = s.write_all(b"HTTP/1.1 200 OK\r\n\r\ndecoy").await;
                }
            }
        });

        let server_opts = InboundTLSOptions {
            enabled: true,
            server_name: "www.microsoft.com".into(),
            alpn: vec!["h2".to_string()].into(),
            reality: Some(InboundRealityOptions {
                enabled: true,
                private_key: sk_b64,
                short_id: vec!["01020304".to_string()].into(),
                handshake: InboundRealityHandshakeOptions {
                    server: sing_box_option::protocol::ServerOptions {
                        server: "127.0.0.1".into(),
                        server_port: decoy_addr.port(),
                    },
                    dialer: Default::default(),
                },
                ..Default::default()
            }),
            ..Default::default()
        };
        let acceptor = build_server_tls(
            &server_opts,
            Some(Arc::new(sing::SystemDialer::new())),
        )
        .unwrap()
        .unwrap();

        let client_opts = OutboundTLSOptions {
            enabled: true,
            server_name: "www.microsoft.com".into(),
            alpn: vec!["h2".to_string()].into(),
            utls: Some(OutboundUTLSOptions {
                enabled: true,
                fingerprint: "chrome".into(),
            }),
            reality: Some(OutboundRealityOptions {
                enabled: true,
                public_key: pk_b64,
                short_id: "01020304".into(),
                key_share: "auto".into(),
            }),
            ..Default::default()
        };
        let connector = build_client_tls("www.microsoft.com", &client_opts)
            .unwrap()
            .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listener.local_addr().unwrap();

        let acc_clone = Arc::clone(&acceptor);
        let srv_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let cancel = CancelToken::new();
            let mut tls = acc_clone.accept(&cancel, Box::new(tcp)).await.unwrap();
            let mut req = [0u8; 4];
            tls.read_exact(&mut req).await.unwrap();
            assert_eq!(&req, b"ping");
            tls.write_all(b"pong").await.unwrap();
        });

        let raw_cli = TcpStream::connect(listen_addr).await.unwrap();
        let cancel = CancelToken::new();
        let mut tls_cli = connector.connect(&cancel, Box::new(raw_cli)).await.unwrap();
        assert_eq!(
            tls_cli.connection_state().alpn_protocol.as_deref(),
            Some(b"h2".as_slice())
        );
        tls_cli.write_all(b"ping").await.unwrap();
        let mut resp = [0u8; 4];
        tls_cli.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"pong");
        srv_task.await.unwrap();

        // Also verify unauthenticated probe triggers live fallback to `decoy_listener`!
        let probe_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let probe_addr = probe_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (tcp, _) = probe_listener.accept().await.unwrap();
            let cancel = CancelToken::new();
            let res = acceptor.accept(&cancel, Box::new(tcp)).await;
            assert!(res.is_err());
        });
        let mut probe_cli = TcpStream::connect(probe_addr).await.unwrap();
        probe_cli.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        let mut decoy_reply = [0u8; 24];
        probe_cli.read_exact(&mut decoy_reply).await.unwrap();
        assert_eq!(&decoy_reply, b"HTTP/1.1 200 OK\r\n\r\ndecoy");
    }

    #[test]
    fn test_h_keep_top_and_flag_country_extraction() {
        assert_eq!(extract_country_from_tag("🇩🇪 Frankfurt #1"), Some("DE".into()));
        assert_eq!(extract_country_from_tag("🇺🇸 US-West"), Some("US".into()));

        let kt = KeepTopController::new(Some(KeepTopOptions {
            count: 2,
            countries: vec!["DE".to_string(), "NL".to_string()].into(),
            pinned: vec!["pinned-node".to_string()].into(),
            ..Default::default()
        }));
        let lazy = vec![
            "🇩🇪 de-slow".to_string(),
            "🇩🇪 de-fast".to_string(),
            "🇳🇱 nl-mid".to_string(),
            "🇺🇸 us-ultra-fast".to_string(),
            "pinned-node".to_string(),
        ];
        let mut hist = HashMap::new();
        hist.insert(
            "🇩🇪 de-slow".into(),
            URLTestHistory {
                delay_ms: 250,
                ..Default::default()
            },
        );
        hist.insert(
            "🇩🇪 de-fast".into(),
            URLTestHistory {
                delay_ms: 40,
                ..Default::default()
            },
        );
        hist.insert(
            "🇳🇱 nl-mid".into(),
            URLTestHistory {
                delay_ms: 80,
                ..Default::default()
            },
        );
        hist.insert(
            "🇺🇸 us-ultra-fast".into(),
            URLTestHistory {
                delay_ms: 15,
                ..Default::default()
            },
        );
        let kept = kt.recompute(&lazy, &hist);
        assert!(kept.contains("🇩🇪 de-fast"));
        assert!(kept.contains("🇳🇱 nl-mid"));
        assert!(kept.contains("pinned-node"));
        assert!(!kept.contains("🇩🇪 de-slow"));
        assert!(!kept.contains("🇺🇸 us-ultra-fast"));
    }
}
