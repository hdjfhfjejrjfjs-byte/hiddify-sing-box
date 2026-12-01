//! Shared runtime wiring context and listener helpers for `sing-box-protocol`.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use sing::{BoxStream, Socksaddr};
use sing_box_common::adapter::{
    DnsTransportManager, EndpointManager, InboundContext, OutboundManager, Router, WarpProfileStore,
};
use sing_box_common::dialer::accept_proxy_protocol;
use sing_box_common::log::ContextLogger;
use sing_box_common::monitoring::MonitoringHub;
use sing_box_dns::DnsRouter;
use sing_box_option::badoption::NetworkList;
use sing_box_option::protocol::ListenOptions;
use tokio::net::{TcpListener, UdpSocket};

#[derive(Clone)]
pub struct ProtocolContext {
    pub outbound_manager: Arc<dyn OutboundManager>,
    pub endpoint_manager: Option<Arc<dyn EndpointManager>>,
    pub dns_router: Arc<DnsRouter>,
    pub router: Arc<dyn Router>,
    pub monitoring: Arc<MonitoringHub>,
    pub interface_monitor: Option<Arc<dyn sing_tun::DefaultInterfaceMonitor>>,
    pub warp_store: Option<Arc<dyn WarpProfileStore>>,
    pub logger: ContextLogger,
}

impl ProtocolContext {
    pub fn dns_manager(&self) -> Arc<dyn DnsTransportManager> {
        Arc::clone(self.dns_router.registry()) as Arc<dyn DnsTransportManager>
    }

    pub fn default_dialer(&self) -> Option<Arc<dyn sing::Dialer>> {
        self.outbound_manager
            .default_outbound()
            .map(|o| o as Arc<dyn sing::Dialer>)
            .or_else(|| Some(Arc::new(sing::SystemDialer::default())))
    }
}

pub fn default_networks(list: &NetworkList) -> Vec<String> {
    if list.is_empty() {
        vec!["tcp".to_string(), "udp".to_string()]
    } else {
        list.0.to_vec()
    }
}

pub fn listen_socket_addr(listen: &ListenOptions) -> SocketAddr {
    let ip = listen.listen.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    SocketAddr::new(ip, listen.listen_port)
}

pub async fn bind_tcp_listener(listen: &ListenOptions) -> io::Result<TcpListener> {
    let addr = listen_socket_addr(listen);
    let mut attempts = 0u8;
    loop {
        match TcpListener::bind(addr).await {
            Ok(l) => return Ok(l),
            Err(e) if e.kind() == io::ErrorKind::AddrInUse && attempts < 10 => {
                attempts += 1;
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            Err(e) => return Err(e),
        }
    }
}

pub async fn bind_udp_socket(listen: &ListenOptions) -> io::Result<UdpSocket> {
    let addr = listen_socket_addr(listen);
    let mut attempts = 0u8;
    loop {
        match UdpSocket::bind(addr).await {
            Ok(u) => return Ok(u),
            Err(e) if e.kind() == io::ErrorKind::AddrInUse && attempts < 10 => {
                attempts += 1;
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            Err(e) => return Err(e),
        }
    }
}

/// Unwraps optional HAProxy PROXY protocol v1/v2 header when enabled on `ListenOptions`.
pub async fn unwrap_inbound_tcp(
    stream: BoxStream,
    peer: SocketAddr,
    listen: &ListenOptions,
) -> io::Result<(BoxStream, Socksaddr)> {
    let default_src = Socksaddr::from_socket_addr(peer);
    if !listen.proxy_protocol {
        return Ok((stream, default_src));
    }
    let (s, addrs) = accept_proxy_protocol(stream, listen.proxy_protocol_accept_no_header).await?;
    let src = addrs.map(|(real_src, _)| real_src).unwrap_or(default_src);
    Ok((s, src))
}

pub fn new_inbound_ctx(
    inbound_type: &str,
    inbound_tag: &str,
    network: &str,
    source: Socksaddr,
    destination: Socksaddr,
    user: Option<String>,
) -> InboundContext {
    InboundContext {
        inbound: inbound_tag.to_string(),
        inbound_type: inbound_type.to_string(),
        network: network.to_string(),
        source,
        destination: destination.clone(),
        origin_destination: destination,
        user: user.unwrap_or_default(),
        ..Default::default()
    }
}
