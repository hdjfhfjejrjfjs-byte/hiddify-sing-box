#![forbid(unsafe_code)]

pub mod context;
pub mod endpoint;
pub mod group;
pub mod inbound;
pub mod juicity;
pub mod shadowquic;
pub mod naive;
pub mod outbound_core;
pub mod outbound_ext;
pub mod trojan;

use std::sync::Arc;

pub use context::ProtocolContext;
pub use sing_box_common::adapter::{Endpoint, Inbound, Outbound, OutboundGroup};

use sing_box_option::constant::TYPE_HINVALID_CONFIG;
use sing_box_option::protocol::{
    Endpoint as EndpointOption, EndpointSpecific, Inbound as InboundOption, InboundSpecific,
    Outbound as OutboundOption, OutboundSpecific,
};

use crate::endpoint::{
    AwgEndpoint, MasqueClientEndpoint, MasqueServerEndpoint, OpenConnectEndpoint,
    OpenVpnClientEndpoint, OpenVpnServerEndpoint, TailscaleEndpoint, TunnelClientEndpoint,
    TunnelServerEndpoint, WarpEndpoint, WireGuardEndpoint,
};
use crate::group::{
    BalancerOutbound, FallbackOutbound, HInvalidEndpoint, HInvalidOutbound, HLazyEndpoint,
    HLazyOutbound, SelectorOutbound, UrlTestOutbound,
};
use crate::inbound::{
    AnyTlsInbound, BondInbound, CallInbound, CloudflaredInbound, DirectInbound, HttpMixedInbound,
    Hysteria2Inbound, HysteriaInbound, MieruInbound, RedirectInbound, ShadowsocksInbound,
    ShadowTlsInbound, SnellInbound, SocksInbound, SshInbound, SudokuInbound, TailcatInbound,
    TrustTunnelInbound, TuicInbound, TunInbound, VLESSInbound, VMessInbound,
};
use crate::juicity::{JuicityInbound, JuicityOutbound};
use crate::shadowquic::{ShadowQUICInbound, ShadowQUICOutbound};
use crate::naive::{NaiveInbound, NaiveOutbound};
use crate::outbound_core::{
    AnyTlsOutbound, BlockOutbound, BridgeOutbound, DirectOutbound, HttpOutbound, Hysteria2Outbound,
    HysteriaOutbound, ShadowsocksOutbound, ShadowTlsOutbound, SnellOutbound, SocksOutbound,
    TuicOutbound, VLESSOutbound, VMessOutbound,
};
use crate::outbound_ext::{
    BondOutbound, CallOutbound, DnsttOutbound, GooseRelayOutbound, LegacyWireGuardOutbound,
    MasqueOutbound, MasterDnsOutbound, MieruOutbound, PsiphonOutbound, SoarOutbound, SshOutbound,
    SudokuOutbound, TailcatOutbound, TorOutbound, TrustTunnelOutbound, XrayOutbound,
};
use crate::trojan::{TrojanInbound, TrojanOutbound};

/// Extracts static outbound dependency tags (e.g. `detour`, group `outbounds`, `bond` members)
/// directly from parsed `OutboundOption` without instantiating network sockets.
pub fn outbound_dependencies(opt: &OutboundOption) -> Vec<String> {
    let mut deps = Vec::new();
    let mut push_non_empty = |s: &str| {
        if !s.is_empty() && !deps.iter().any(|x| x == s) {
            deps.push(s.to_string());
        }
    };
    match &opt.specific {
        OutboundSpecific::Direct(o) => push_non_empty(&o.dialer.detour),
        OutboundSpecific::SOCKS(o) => push_non_empty(&o.dialer.detour),
        OutboundSpecific::HTTP(o) => push_non_empty(&o.dialer.detour),
        OutboundSpecific::Shadowsocks(o) => push_non_empty(&o.dialer.detour),
        OutboundSpecific::ShadowsocksR(o) => push_non_empty(&o.dialer.detour),
        OutboundSpecific::VMess(o) => push_non_empty(&o.dialer.detour),
        OutboundSpecific::VLESS(o) => push_non_empty(&o.dialer.detour),
        OutboundSpecific::Trojan(o) => push_non_empty(&o.dialer.detour),
        OutboundSpecific::Naive(o) => push_non_empty(&o.dialer.detour),
        OutboundSpecific::Hysteria(o) => push_non_empty(&o.dialer.detour),
        OutboundSpecific::Hysteria2(o) => push_non_empty(&o.dialer.detour),
        OutboundSpecific::TUIC(o) => push_non_empty(&o.dialer.detour),
        OutboundSpecific::Juicity(o) => push_non_empty(&o.dialer.detour),
        OutboundSpecific::ShadowQUIC(o) => push_non_empty(&o.dialer.detour),
        OutboundSpecific::AnyTLS(o) => push_non_empty(&o.dialer.detour),
        OutboundSpecific::ShadowTLS(o) => push_non_empty(&o.dialer.detour),
        OutboundSpecific::Snell(o) => push_non_empty(&o.dialer.detour),
        OutboundSpecific::SSH(o) => push_non_empty(&o.dialer.detour),
        OutboundSpecific::Tor(o) => push_non_empty(&o.dialer.detour),
        OutboundSpecific::TrustTunnel(o) => push_non_empty(&o.dialer.detour),
        OutboundSpecific::Mieru(o) => push_non_empty(&o.dialer.detour),
        OutboundSpecific::Psiphon(o) => push_non_empty(&o.dialer.detour),
        OutboundSpecific::Dnstt(o) => push_non_empty(&o.dialer.detour),
        OutboundSpecific::MasterDNS(o) => push_non_empty(&o.dialer.detour),
        OutboundSpecific::Soar(o) => push_non_empty(&o.dialer.detour),
        OutboundSpecific::GooseRelay(o) => push_non_empty(&o.dialer.detour),
        OutboundSpecific::Sudoku(o) => push_non_empty(&o.dialer.detour),
        OutboundSpecific::Call(o) => push_non_empty(&o.dialer.detour),
        OutboundSpecific::MASQUE(o) => {
            push_non_empty(&o.dialer.detour);
            push_non_empty(&o.profile.detour);
        }
        OutboundSpecific::Tailcat(o) => push_non_empty(&o.dialer.detour),
        OutboundSpecific::LegacyWireGuard(o) => push_non_empty(&o.dialer.detour),
        OutboundSpecific::Xray(o) => push_non_empty(&o.dialer.detour),
        OutboundSpecific::Bond(o) => {
            for m in &o.outbounds {
                for sub_d in outbound_dependencies(&m.outbound) {
                    push_non_empty(&sub_d);
                }
            }
        }
        OutboundSpecific::Selector(o) => {
            for t in &o.outbounds {
                push_non_empty(t);
            }
        }
        OutboundSpecific::URLTest(o) => {
            for t in &o.outbounds {
                push_non_empty(t);
            }
        }
        OutboundSpecific::Balancer(o) => {
            for t in &o.outbounds {
                push_non_empty(t);
            }
        }
        OutboundSpecific::Fallback(o) => {
            for t in &o.outbounds {
                push_non_empty(t);
            }
        }
        OutboundSpecific::HLazy(o) => {
            for t in &o.dependencies {
                push_non_empty(t);
            }
        }
        OutboundSpecific::Block(_)
        | OutboundSpecific::Bridge(_)
        | OutboundSpecific::Custom(_)
        | OutboundSpecific::HInvalid(_) => {}
    }
    deps
}

/// Extracts static endpoint dependency tags (e.g. `detour`) directly from parsed `EndpointOption`.
pub fn endpoint_dependencies(opt: &EndpointOption) -> Vec<String> {
    let mut deps = Vec::new();
    let mut push_non_empty = |s: &str| {
        if !s.is_empty() && !deps.iter().any(|x| x == s) {
            deps.push(s.to_string());
        }
    };
    match &opt.specific {
        EndpointSpecific::WireGuard(o) => push_non_empty(&o.dialer.detour),
        EndpointSpecific::Awg(o) => push_non_empty(&o.dialer.detour),
        EndpointSpecific::WARP(o) => {
            push_non_empty(&o.dialer.detour);
            push_non_empty(&o.profile.detour);
        }
        EndpointSpecific::MASQUEClient(o) => push_non_empty(&o.dialer.detour),
        EndpointSpecific::OpenVPNClient(o) => push_non_empty(&o.dialer.detour),
        EndpointSpecific::OpenConnect(o) => push_non_empty(&o.dialer.detour),
        EndpointSpecific::Tailscale(o) => push_non_empty(&o.dialer.detour),
        EndpointSpecific::TunnelClient(o) => {
            for d in outbound_dependencies(&o.outbound) {
                push_non_empty(&d);
            }
        }
        EndpointSpecific::HLazy(o) => {
            for d in &o.dependencies {
                push_non_empty(d);
            }
        }
        EndpointSpecific::MASQUEServer(_)
        | EndpointSpecific::OpenVPNServer(_)
        | EndpointSpecific::TunnelServer(_)
        | EndpointSpecific::HInvalid(_) => {}
    }
    deps
}

/// Instantiates any of the 26 supported Inbound types from `InboundOption`.
pub fn build_inbound(opt: &InboundOption, ctx: &ProtocolContext) -> Result<Arc<dyn Inbound>, String> {
    let tag = opt.tag.clone();
    match &opt.specific {
        InboundSpecific::Tun(o) => Ok(TunInbound::from_options(tag, (**o).clone(), ctx.clone())?),
        InboundSpecific::Redirect(o) => {
            Ok(RedirectInbound::from_redirect(tag, (**o).clone(), ctx.clone()))
        }
        InboundSpecific::TProxy(o) => {
            Ok(RedirectInbound::from_tproxy(tag, (**o).clone(), ctx.clone()))
        }
        InboundSpecific::Direct(o) => {
            Ok(DirectInbound::from_options(tag, (**o).clone(), ctx.clone()))
        }
        InboundSpecific::Socks(o) => {
            Ok(SocksInbound::from_options(tag, (**o).clone(), ctx.clone()))
        }
        InboundSpecific::Http(o) => Ok(HttpMixedInbound::from_options(
            false,
            tag,
            (**o).clone(),
            ctx.clone(),
        )?),
        InboundSpecific::Mixed(o) => Ok(HttpMixedInbound::from_options(
            true,
            tag,
            (**o).clone(),
            ctx.clone(),
        )?),
        InboundSpecific::Shadowsocks(o) => {
            Ok(ShadowsocksInbound::from_options(tag, (**o).clone(), ctx.clone())?)
        }
        InboundSpecific::VMess(o) => {
            Ok(VMessInbound::from_options(tag, (**o).clone(), ctx.clone())?)
        }
        InboundSpecific::VLESS(o) => {
            Ok(VLESSInbound::from_options(tag, (**o).clone(), ctx.clone())?)
        }
        InboundSpecific::Trojan(o) => {
            Ok(TrojanInbound::from_options(tag, (**o).clone(), ctx.clone())?)
        }
        InboundSpecific::Naive(o) => {
            Ok(NaiveInbound::from_options(tag, (**o).clone(), ctx.clone())?)
        }
        InboundSpecific::Hysteria(o) => {
            Ok(HysteriaInbound::from_options(tag, (**o).clone(), ctx.clone())?)
        }
        InboundSpecific::Hysteria2(o) => {
            Ok(Hysteria2Inbound::from_options(tag, (**o).clone(), ctx.clone())?)
        }
        InboundSpecific::TUIC(o) => Ok(TuicInbound::from_options(tag, (**o).clone(), ctx.clone())?),
        InboundSpecific::Juicity(o) => {
            Ok(JuicityInbound::from_options(tag, (**o).clone(), ctx.clone())?)
        }
        InboundSpecific::ShadowQUIC(o) => {
            Ok(ShadowQUICInbound::from_options(tag, (**o).clone(), ctx.clone())?)
        }
        InboundSpecific::AnyTLS(o) => {
            Ok(AnyTlsInbound::from_options(tag, (**o).clone(), ctx.clone())?)
        }
        InboundSpecific::ShadowTLS(o) => {
            Ok(ShadowTlsInbound::from_options(tag, (**o).clone(), ctx.clone())?)
        }
        InboundSpecific::Snell(o) => {
            Ok(SnellInbound::from_options(tag, (**o).clone(), ctx.clone())?)
        }
        InboundSpecific::SSH(o) => Ok(SshInbound::from_options(tag, (**o).clone(), ctx.clone())?),
        InboundSpecific::TrustTunnel(o) => {
            Ok(TrustTunnelInbound::from_options(tag, (**o).clone(), ctx.clone())?)
        }
        InboundSpecific::Mieru(o) => {
            Ok(MieruInbound::from_options(tag, (**o).clone(), ctx.clone()))
        }
        InboundSpecific::Sudoku(o) => {
            Ok(SudokuInbound::from_options(tag, (**o).clone(), ctx.clone())?)
        }
        InboundSpecific::Call(o) => Ok(CallInbound::from_options(tag, (**o).clone())?),
        InboundSpecific::Bond(o) => Ok(BondInbound::from_options(tag, (**o).clone(), ctx)?),
        InboundSpecific::Cloudflared(o) => {
            Ok(CloudflaredInbound::from_options(tag, (**o).clone(), ctx.clone())?)
        }
        InboundSpecific::Tailcat(o) => Ok(TailcatInbound::from_options(tag, (**o).clone())?),
    }
}

fn build_outbound_eager(
    opt: &OutboundOption,
    ctx: &ProtocolContext,
) -> Result<Arc<dyn Outbound>, String> {
    let tag = opt.tag.clone();
    match &opt.specific {
        OutboundSpecific::Direct(o) => Ok(DirectOutbound::from_options(tag, o, ctx)?),
        OutboundSpecific::Block(o) => Ok(BlockOutbound::from_options(tag, o)),
        OutboundSpecific::Bridge(o) => Ok(BridgeOutbound::from_options(tag, o)),
        OutboundSpecific::SOCKS(o) => Ok(SocksOutbound::from_options(tag, o, ctx)?),
        OutboundSpecific::HTTP(o) => Ok(HttpOutbound::from_options(tag, o, ctx)?),
        OutboundSpecific::Shadowsocks(o) => Ok(ShadowsocksOutbound::from_options(tag, o, ctx)?),
        OutboundSpecific::ShadowsocksR(o) => {
            Ok(ShadowsocksOutbound::from_ssr_options(tag, o, ctx)?)
        }
        OutboundSpecific::VMess(o) => Ok(VMessOutbound::from_options(tag, o, ctx)?),
        OutboundSpecific::VLESS(o) => Ok(VLESSOutbound::from_options(tag, o, ctx)?),
        OutboundSpecific::Trojan(o) => Ok(TrojanOutbound::from_options(tag, o, ctx)?),
        OutboundSpecific::Naive(o) => Ok(NaiveOutbound::from_options(tag, o, ctx)?),
        OutboundSpecific::Hysteria(o) => Ok(HysteriaOutbound::from_options(tag, o, ctx)?),
        OutboundSpecific::Hysteria2(o) => Ok(Hysteria2Outbound::from_options(tag, o, ctx)?),
        OutboundSpecific::TUIC(o) => Ok(TuicOutbound::from_options(tag, o, ctx)?),
        OutboundSpecific::Juicity(o) => Ok(JuicityOutbound::from_options(tag, o, ctx)?),
        OutboundSpecific::ShadowQUIC(o) => Ok(ShadowQUICOutbound::from_options(tag, o, ctx)?),
        OutboundSpecific::AnyTLS(o) => Ok(AnyTlsOutbound::from_options(tag, o, ctx)?),
        OutboundSpecific::ShadowTLS(o) => Ok(ShadowTlsOutbound::from_options(tag, o, ctx)?),
        OutboundSpecific::Snell(o) => Ok(SnellOutbound::from_options(tag, o, ctx)?),
        OutboundSpecific::SSH(o) => Ok(SshOutbound::from_options(tag, o, ctx)?),
        OutboundSpecific::Tor(o) => Ok(TorOutbound::from_options(tag, o, ctx)?),
        OutboundSpecific::TrustTunnel(o) => Ok(TrustTunnelOutbound::from_options(tag, o, ctx)?),
        OutboundSpecific::Mieru(o) => Ok(MieruOutbound::from_options(tag, o, ctx)?),
        OutboundSpecific::Psiphon(o) => Ok(PsiphonOutbound::from_options(tag, o, ctx)?),
        OutboundSpecific::Dnstt(o) => Ok(DnsttOutbound::from_options(tag, o, ctx)?),
        OutboundSpecific::MasterDNS(o) => Ok(MasterDnsOutbound::from_options(tag, o, ctx)?),
        OutboundSpecific::Soar(o) => Ok(SoarOutbound::from_options(tag, o, ctx)?),
        OutboundSpecific::GooseRelay(o) => Ok(GooseRelayOutbound::from_options(tag, o, ctx)?),
        OutboundSpecific::Sudoku(o) => Ok(SudokuOutbound::from_options(tag, o, ctx)?),
        OutboundSpecific::Call(o) => Ok(CallOutbound::from_options(tag, o, ctx)?),
        OutboundSpecific::Bond(o) => Ok(BondOutbound::from_options(tag, o, ctx)?),
        OutboundSpecific::MASQUE(o) => Ok(MasqueOutbound::from_options(tag, o, ctx)?),
        OutboundSpecific::Tailcat(o) => Ok(TailcatOutbound::from_options(tag, o, ctx)?),
        OutboundSpecific::LegacyWireGuard(o) => {
            Ok(LegacyWireGuardOutbound::from_options(tag, o, ctx)?)
        }
        OutboundSpecific::Xray(o) => Ok(XrayOutbound::from_options(tag, o, ctx)?),
        OutboundSpecific::Selector(o) => Ok(SelectorOutbound::from_options(tag, o, ctx)?),
        OutboundSpecific::URLTest(o) => Ok(UrlTestOutbound::from_options(tag, o, ctx)?),
        OutboundSpecific::Balancer(o) => Ok(BalancerOutbound::from_options(tag, o, ctx)?),
        OutboundSpecific::Fallback(o) => Ok(FallbackOutbound::from_options(tag, o, ctx)?),
        OutboundSpecific::HInvalid(o) => Ok(HInvalidOutbound::new(tag, o)),
        OutboundSpecific::HLazy(o) => {
            if let Some(ref sub_spec) = o.outbound {
                let mut sub = OutboundOption {
                    outbound_type: o.original_type.clone(),
                    tag: tag.clone(),
                    lazy: false,
                    specific: (**sub_spec).clone(),
                };
                sub.migrate_tls_fragment();
                let ctx_cloned = ctx.clone();
                let deps = o.dependencies.clone();
                let orig = o.original_type.clone();
                Ok(HLazyOutbound::new(
                    tag,
                    orig,
                    deps,
                    Arc::new(move || build_outbound_eager(&sub, &ctx_cloned)),
                    Arc::clone(&ctx.monitoring),
                ))
            } else {
                Err(format!("hlazy outbound [{tag}] missing inner spec"))
            }
        }
        OutboundSpecific::Custom(_) => Err(format!("custom outbound [{tag}] has no registered builder")),
    }
}

/// Instantiates an `Outbound` (wrapping with `HLazyOutbound` when `opt.lazy == true` on non-groups).
pub fn build_outbound(opt: &OutboundOption, ctx: &ProtocolContext) -> Result<Arc<dyn Outbound>, String> {
    let is_group_or_special = matches!(
        opt.specific,
        OutboundSpecific::Direct(_)
            | OutboundSpecific::Block(_)
            | OutboundSpecific::Selector(_)
            | OutboundSpecific::URLTest(_)
            | OutboundSpecific::Balancer(_)
            | OutboundSpecific::Fallback(_)
            | OutboundSpecific::HInvalid(_)
            | OutboundSpecific::HLazy(_)
    );
    if opt.lazy && !is_group_or_special {
        let mut inner_opt = opt.clone();
        inner_opt.lazy = false;
        let deps = outbound_dependencies(&inner_opt);
        let ctx_cloned = ctx.clone();
        return Ok(HLazyOutbound::new(
            opt.tag.clone(),
            opt.outbound_type.clone(),
            deps,
            Arc::new(move || build_outbound_eager(&inner_opt, &ctx_cloned)),
            Arc::clone(&ctx.monitoring),
        ));
    }
    build_outbound_eager(opt, ctx)
}

/// Graceful `hinvalid` builder: if an outbound fails validation or construction, returns an
/// `HInvalidOutbound` placeholder instead of aborting the whole `Box` instance.
pub fn build_outbound_graceful(opt: &OutboundOption, ctx: &ProtocolContext) -> Arc<dyn Outbound> {
    match build_outbound(opt, ctx) {
        Ok(out) => out,
        Err(err) => HInvalidOutbound::from_build_error(opt.tag.clone(), &opt.outbound_type, err),
    }
}

fn build_endpoint_eager(
    opt: &EndpointOption,
    ctx: &ProtocolContext,
) -> Result<Arc<dyn Endpoint>, String> {
    let tag = opt.tag.clone();
    match &opt.specific {
        EndpointSpecific::WireGuard(o) => Ok(WireGuardEndpoint::from_options(tag, o, ctx)?),
        EndpointSpecific::Awg(o) => Ok(AwgEndpoint::from_awg_options(tag, o, ctx)?),
        EndpointSpecific::WARP(o) => Ok(WarpEndpoint::from_options(tag, o, ctx)?),
        EndpointSpecific::MASQUEClient(o) => Ok(MasqueClientEndpoint::from_options(tag, o, ctx)?),
        EndpointSpecific::MASQUEServer(o) => {
            Ok(MasqueServerEndpoint::from_options(tag, o, ctx.clone())?)
        }
        EndpointSpecific::OpenVPNClient(o) => Ok(OpenVpnClientEndpoint::from_options(tag, o, ctx)?),
        EndpointSpecific::OpenVPNServer(o) => {
            Ok(OpenVpnServerEndpoint::from_options(tag, o, ctx.clone())?)
        }
        EndpointSpecific::OpenConnect(o) => Ok(OpenConnectEndpoint::from_options(tag, o, ctx)?),
        EndpointSpecific::Tailscale(o) => Ok(TailscaleEndpoint::from_options(tag, o, ctx)?),
        EndpointSpecific::TunnelClient(o) => Ok(TunnelClientEndpoint::from_options(tag, o, ctx)?),
        EndpointSpecific::TunnelServer(o) => {
            Ok(TunnelServerEndpoint::from_options(tag, o, ctx.clone())?)
        }
        EndpointSpecific::HInvalid(o) => Ok(HInvalidEndpoint::new(tag, o)),
        EndpointSpecific::HLazy(o) => {
            if let Some(ref sub_spec) = o.endpoint {
                let sub = EndpointOption {
                    endpoint_type: o.original_type.clone(),
                    tag: tag.clone(),
                    lazy: false,
                    specific: (**sub_spec).clone(),
                };
                let ctx_cloned = ctx.clone();
                Ok(HLazyEndpoint::new(
                    tag,
                    o.original_type.clone(),
                    o.dependencies.clone(),
                    Arc::new(move || build_endpoint_eager(&sub, &ctx_cloned)),
                    Arc::clone(&ctx.monitoring),
                ))
            } else {
                Err(format!("hlazy endpoint [{tag}] missing inner spec"))
            }
        }
    }
}

pub type BuiltEndpointPair = (Arc<dyn Endpoint>, Option<Arc<HLazyEndpoint>>);

/// Instantiates an `Endpoint`, returning both the trait object and an optional `Arc<HLazyEndpoint>`
/// handle when `opt.lazy == true` (allowing callers to invoke `.hold()` for endpoint-bound DNS).
pub fn build_endpoint_with_lazy_handle(
    opt: &EndpointOption,
    ctx: &ProtocolContext,
) -> Result<BuiltEndpointPair, String> {
    let is_special = matches!(
        opt.specific,
        EndpointSpecific::HInvalid(_) | EndpointSpecific::HLazy(_)
    );
    if opt.lazy && !is_special {
        let mut inner_opt = opt.clone();
        inner_opt.lazy = false;
        let deps = endpoint_dependencies(&inner_opt);
        let ctx_cloned = ctx.clone();
        let lazy = HLazyEndpoint::new(
            opt.tag.clone(),
            opt.endpoint_type.clone(),
            deps,
            Arc::new(move || build_endpoint_eager(&inner_opt, &ctx_cloned)),
            Arc::clone(&ctx.monitoring),
        );
        let dyn_ep: Arc<dyn Endpoint> = lazy.clone();
        return Ok((dyn_ep, Some(lazy)));
    }
    let ep = build_endpoint_eager(opt, ctx)?;
    Ok((ep, None))
}

pub fn build_endpoint(opt: &EndpointOption, ctx: &ProtocolContext) -> Result<Arc<dyn Endpoint>, String> {
    build_endpoint_with_lazy_handle(opt, ctx).map(|(ep, _)| ep)
}

/// Graceful `hinvalid` endpoint builder.
pub fn build_endpoint_graceful(opt: &EndpointOption, ctx: &ProtocolContext) -> BuiltEndpointPair {
    match build_endpoint_with_lazy_handle(opt, ctx) {
        Ok(pair) => pair,
        Err(err) => (
            HInvalidEndpoint::from_build_error(opt.tag.clone(), &opt.endpoint_type, err),
            None,
        ),
    }
}

/// Returns `true` if `outbound_type` is a non-proxy utility outbound (`direct`, `block`, `dns`).
pub fn is_utility_outbound_type(outbound_type: &str) -> bool {
    matches!(outbound_type, "direct" | "block" | "dns")
}

/// Returns `true` if the `Outbound` is an `HInvalidOutbound` placeholder.
pub fn is_invalid_outbound(out: &dyn Outbound) -> bool {
    out.outbound_type() == TYPE_HINVALID_CONFIG
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::io;
    use std::net::SocketAddr;

    use async_trait::async_trait;
    use parking_lot::RwLock;
    use sing::{ArcPacketConn, BoxStream, CancelToken, Socksaddr};
    use sing_box_common::adapter::{
        ConnectionTracker, InboundContext, Lifecycle, OutboundManager, PreMatchAction,
        PreMatchResult, ProxyStatus, Router, RuleSet, StartStage,
    };
    use sing_box_common::log::ContextLogger;
    use sing_box_common::monitoring::MonitoringHub;
    use sing_box_dns::DnsRouter;
    use sing_box_option::dns::DNSOptions;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[derive(Default)]
    struct TestRegistry {
        outbounds: RwLock<HashMap<String, Arc<dyn Outbound>>>,
        default_tag: RwLock<String>,
    }

    impl TestRegistry {
        fn insert(&self, out: Arc<dyn Outbound>) {
            let tag = out.tag().to_string();
            let mut w = self.outbounds.write();
            if w.is_empty() {
                *self.default_tag.write() = tag.clone();
            }
            w.insert(tag, out);
        }
    }

    impl OutboundManager for TestRegistry {
        fn outbound(&self, tag: &str) -> Option<Arc<dyn Outbound>> {
            self.outbounds.read().get(tag).cloned()
        }
        fn default_outbound(&self) -> Option<Arc<dyn Outbound>> {
            let def = self.default_tag.read().clone();
            self.outbound(&def)
        }
        fn outbounds(&self) -> Vec<Arc<dyn Outbound>> {
            self.outbounds.read().values().cloned().collect()
        }
    }

    struct DirectEchoRouter;

    #[async_trait]
    impl Lifecycle for DirectEchoRouter {}

    #[async_trait]
    impl Router for DirectEchoRouter {
        async fn route_stream(
            &self,
            _cancel: CancelToken,
            mut stream: BoxStream,
            ctx: InboundContext,
        ) -> io::Result<()> {
            let addr = ctx
                .destination
                .socket_addr()
                .ok_or_else(|| io::Error::other("expected socket addr"))?;
            let mut remote = tokio::net::TcpStream::connect(addr).await?;
            let _ = tokio::io::copy_bidirectional(&mut stream, &mut remote).await;
            Ok(())
        }

        async fn route_packet_conn(
            &self,
            _cancel: CancelToken,
            _conn: ArcPacketConn,
            _ctx: InboundContext,
        ) -> io::Result<()> {
            Ok(())
        }

        fn pre_match(&self, _ctx: &InboundContext, _first_packet: &[u8]) -> PreMatchResult {
            PreMatchResult {
                action: PreMatchAction::Continue,
                outbound: None,
                destination: None,
                udp_timeout: None,
            }
        }

        async fn hijack_dns_packet(
            &self,
            _cancel: &CancelToken,
            payload: &[u8],
            _ctx: &InboundContext,
        ) -> io::Result<Vec<u8>> {
            use sing_box_dns::wire::{DnsMessage, DnsRdata, DnsRecord, QTYPE_A};
            let mut msg = DnsMessage::decode(payload)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            msg.is_response = true;
            msg.recursion_available = true;
            if let Some(q) = msg.questions.first().cloned() {
                if q.qtype == QTYPE_A {
                    msg.answers.push(DnsRecord {
                        name: q.name,
                        rtype: QTYPE_A,
                        rclass: 1,
                        ttl: 60,
                        rdata: DnsRdata::A(std::net::Ipv4Addr::LOCALHOST),
                    });
                }
            }
            Ok(msg.encode())
        }

        fn rule_set(&self, _tag: &str) -> Option<Arc<dyn RuleSet>> {
            None
        }

        fn append_tracker(&self, _tracker: Arc<dyn ConnectionTracker>) {}

        fn reset_network(&self) {}
    }

    fn make_test_ctx() -> (ProtocolContext, Arc<TestRegistry>) {
        let reg = Arc::new(TestRegistry::default());
        let monitoring = MonitoringHub::new(None, false);
        let logger = ContextLogger::nop();
        let dns_router = DnsRouter::from_options(
            &DNSOptions::default(),
            Some(Arc::clone(&reg) as Arc<dyn OutboundManager>),
            Some(Arc::clone(&monitoring)),
            logger.clone(),
        )
        .unwrap();
        let ctx = ProtocolContext {
            outbound_manager: Arc::clone(&reg) as Arc<dyn OutboundManager>,
            endpoint_manager: None,
            dns_router,
            router: Arc::new(DirectEchoRouter),
            monitoring,
            interface_monitor: None,
            warp_store: None,
            logger,
        };
        (ctx, reg)
    }

    async fn spawn_tcp_echo() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        addr
    }

    fn alloc_free_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    #[tokio::test]
    async fn test_h_socks_shadowsocks_sudoku_e2e_loopback() {
        let echo_addr = spawn_tcp_echo().await;
        let (ctx, _reg) = make_test_ctx();
        let cancel = CancelToken::new();

        // 1. SOCKS5 Inbound <-> Outbound
        let socks_port = alloc_free_port();
        let socks_in: InboundOption = serde_json::from_value(serde_json::json!({
            "type": "socks",
            "tag": "socks-in",
            "listen": "127.0.0.1",
            "listen_port": socks_port,
            "users": [{ "username": "u1", "password": "p1" }]
        }))
        .unwrap();
        let socks_in_inst = build_inbound(&socks_in, &ctx).unwrap();
        socks_in_inst
            .start_stage(StartStage::Start, &cancel)
            .await
            .unwrap();

        let socks_out: OutboundOption = serde_json::from_value(serde_json::json!({
            "type": "socks",
            "tag": "socks-out",
            "server": "127.0.0.1",
            "server_port": socks_port,
            "username": "u1",
            "password": "p1"
        }))
        .unwrap();
        let socks_out_inst = build_outbound(&socks_out, &ctx).unwrap();
        let mut s = socks_out_inst
            .dial_stream(&cancel, &Socksaddr::from_socket_addr(echo_addr))
            .await
            .unwrap();
        s.write_all(b"ping-socks").await.unwrap();
        let mut reply = [0u8; 10];
        s.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ping-socks");
        socks_in_inst.close().await.unwrap();

        // 2. Shadowsocks 2022-blake3-aes-128-gcm Inbound <-> Outbound
        let ss_port = alloc_free_port();
        let ss_key = "AAAAAAAAAAAAAAAAAAAAAA==";
        let ss_in: InboundOption = serde_json::from_value(serde_json::json!({
            "type": "shadowsocks",
            "tag": "ss-in",
            "listen": "127.0.0.1",
            "listen_port": ss_port,
            "method": "2022-blake3-aes-128-gcm",
            "password": ss_key
        }))
        .unwrap();
        let ss_in_inst = build_inbound(&ss_in, &ctx).unwrap();
        ss_in_inst
            .start_stage(StartStage::Start, &cancel)
            .await
            .unwrap();

        let ss_out: OutboundOption = serde_json::from_value(serde_json::json!({
            "type": "shadowsocks",
            "tag": "ss-out",
            "server": "127.0.0.1",
            "server_port": ss_port,
            "method": "2022-blake3-aes-128-gcm",
            "password": ss_key
        }))
        .unwrap();
        let ss_out_inst = build_outbound(&ss_out, &ctx).unwrap();
        let mut s = ss_out_inst
            .dial_stream(&cancel, &Socksaddr::from_socket_addr(echo_addr))
            .await
            .unwrap();
        s.write_all(b"ping-ss2022").await.unwrap();
        let mut reply2 = [0u8; 11];
        s.read_exact(&mut reply2).await.unwrap();
        assert_eq!(&reply2, b"ping-ss2022");
        ss_in_inst.close().await.unwrap();

        // 3. Sudoku KIP Inbound <-> Outbound
        let sdk_port = alloc_free_port();
        let sdk_in: InboundOption = serde_json::from_value(serde_json::json!({
            "type": "sudoku",
            "tag": "sdk-in",
            "listen": "127.0.0.1",
            "listen_port": sdk_port,
            "key": "sudoku-shared-secret"
        }))
        .unwrap();
        let sdk_in_inst = build_inbound(&sdk_in, &ctx).unwrap();
        sdk_in_inst
            .start_stage(StartStage::Start, &cancel)
            .await
            .unwrap();

        let sdk_out: OutboundOption = serde_json::from_value(serde_json::json!({
            "type": "sudoku",
            "tag": "sdk-out",
            "server": "127.0.0.1",
            "server_port": sdk_port,
            "key": "sudoku-shared-secret"
        }))
        .unwrap();
        let sdk_out_inst = build_outbound(&sdk_out, &ctx).unwrap();
        let mut s = sdk_out_inst
            .dial_stream(&cancel, &Socksaddr::from_socket_addr(echo_addr))
            .await
            .unwrap();
        s.write_all(b"ping-sudoku").await.unwrap();
        let mut reply3 = [0u8; 11];
        s.read_exact(&mut reply3).await.unwrap();
        assert_eq!(&reply3, b"ping-sudoku");
        sdk_in_inst.close().await.unwrap();
    }

    #[tokio::test]
    async fn test_h_vless_mlkem768_and_naive_h2_loopback() {
        let echo_addr = spawn_tcp_echo().await;
        let (ctx, _reg) = make_test_ctx();
        let cancel = CancelToken::new();

        // 1. VLESS + pure-Rust ML-KEM-768 + X25519 post-quantum encryption (`hiddify-vless-enc`)
        let (x_priv_b64, x_pass_b64) = {
            use base64::Engine as _;
            use base64::engine::general_purpose::URL_SAFE_NO_PAD;
            let sk = x25519_dalek::StaticSecret::from([7u8; 32]);
            let pk = x25519_dalek::PublicKey::from(&sk);
            (
                URL_SAFE_NO_PAD.encode(sk.to_bytes()),
                URL_SAFE_NO_PAD.encode(pk.as_bytes()),
            )
        };
        let vless_port = alloc_free_port();
        let uuid = "b831381d-6324-4d53-ad4f-8cda48b30811";
        let vless_in: InboundOption = serde_json::from_value(serde_json::json!({
            "type": "vless",
            "tag": "vless-in",
            "listen": "127.0.0.1",
            "listen_port": vless_port,
            "users": [{ "name": "alice", "uuid": uuid }],
            "decryption": format!("mlkem768x25519plus.native.600s.{x_priv_b64}")
        }))
        .unwrap();
        let vless_in_inst = build_inbound(&vless_in, &ctx).unwrap();
        vless_in_inst
            .start_stage(StartStage::Start, &cancel)
            .await
            .unwrap();

        let vless_out: OutboundOption = serde_json::from_value(serde_json::json!({
            "type": "vless",
            "tag": "vless-out",
            "server": "127.0.0.1",
            "server_port": vless_port,
            "uuid": uuid,
            "encryption": format!("mlkem768x25519plus.native.0rtt.{x_pass_b64}")
        }))
        .unwrap();
        let vless_out_inst = build_outbound(&vless_out, &ctx).unwrap();
        let mut s = vless_out_inst
            .dial_stream(&cancel, &Socksaddr::from_socket_addr(echo_addr))
            .await
            .unwrap();
        s.write_all(b"ping-vless-pq").await.unwrap();
        let mut reply = [0u8; 13];
        s.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ping-vless-pq");
        vless_in_inst.close().await.unwrap();

        // 2. Pure-Rust NaiveProxy H2 CONNECT + 8-byte padding framing
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_pem = cert.cert.pem();
        let key_pem = cert.key_pair.serialize_pem();
        let naive_port = alloc_free_port();
        let naive_in: InboundOption = serde_json::from_value(serde_json::json!({
            "type": "naive",
            "tag": "naive-in",
            "listen": "127.0.0.1",
            "listen_port": naive_port,
            "users": [{ "username": "neo", "password": "secret" }],
            "tls": {
                "enabled": true,
                "certificate": cert_pem,
                "key": key_pem
            }
        }))
        .unwrap();
        let naive_in_inst = build_inbound(&naive_in, &ctx).unwrap();
        naive_in_inst
            .start_stage(StartStage::Start, &cancel)
            .await
            .unwrap();

        let naive_out: OutboundOption = serde_json::from_value(serde_json::json!({
            "type": "naive",
            "tag": "naive-out",
            "server": "127.0.0.1",
            "server_port": naive_port,
            "username": "neo",
            "password": "secret",
            "tls": {
                "enabled": true,
                "server_name": "localhost",
                "insecure": true
            }
        }))
        .unwrap();
        let naive_out_inst = build_outbound(&naive_out, &ctx).unwrap();
        let mut s = naive_out_inst
            .dial_stream(&cancel, &Socksaddr::from_socket_addr(echo_addr))
            .await
            .unwrap();
        s.write_all(b"ping-naive-h2").await.unwrap();
        let mut reply2 = [0u8; 13];
        s.read_exact(&mut reply2).await.unwrap();
        assert_eq!(&reply2, b"ping-naive-h2");
        naive_in_inst.close().await.unwrap();
    }

    #[tokio::test]
    async fn test_h_groups_hinvalid_hlazy_and_xray_translator() {
        let echo_addr = spawn_tcp_echo().await;
        let (ctx, reg) = make_test_ctx();
        let cancel = CancelToken::new();

        // Broken outbound becomes HInvalidOutbound gracefully without failing config
        let bad_opt: OutboundOption = serde_json::from_value(serde_json::json!({
            "type": "unknown-future-proto",
            "tag": "broken-node"
        }))
        .unwrap();
        let bad_inst = build_outbound_graceful(&bad_opt, &ctx);
        assert!(is_invalid_outbound(bad_inst.as_ref()));
        assert_eq!(bad_inst.status(), ProxyStatus::Failed);
        reg.insert(bad_inst);

        // Lazy direct-like SOCKS outbound
        let socks_port = alloc_free_port();
        let socks_in: InboundOption = serde_json::from_value(serde_json::json!({
            "type": "socks",
            "tag": "s-in",
            "listen": "127.0.0.1",
            "listen_port": socks_port
        }))
        .unwrap();
        let socks_in_inst = build_inbound(&socks_in, &ctx).unwrap();
        socks_in_inst
            .start_stage(StartStage::Start, &cancel)
            .await
            .unwrap();

        // Native pure-Rust Xray outbound translator (`lazy: true`)
        let xray_opt: OutboundOption = serde_json::from_value(serde_json::json!({
            "type": "xray",
            "tag": "xray-socks",
            "lazy": true,
            "xconfig": {
                "outbounds": [{
                    "protocol": "socks",
                    "settings": {
                        "servers": [{ "address": "127.0.0.1", "port": socks_port }]
                    }
                }]
            }
        }))
        .unwrap();
        let xray_inst = build_outbound(&xray_opt, &ctx).unwrap();
        reg.insert(Arc::clone(&xray_inst));

        // Selector + Fallback skipping `broken-node` and routing via `xray-socks`
        let fb_opt: OutboundOption = serde_json::from_value(serde_json::json!({
            "type": "fallback",
            "tag": "fb-group",
            "outbounds": ["broken-node", "xray-socks"]
        }))
        .unwrap();
        let fb_inst = build_outbound(&fb_opt, &ctx).unwrap();
        reg.insert(Arc::clone(&fb_inst));

        let sel_opt: OutboundOption = serde_json::from_value(serde_json::json!({
            "type": "selector",
            "tag": "proxy",
            "outbounds": ["broken-node", "fb-group"],
            "default": "fb-group"
        }))
        .unwrap();
        let sel_inst = build_outbound(&sel_opt, &ctx).unwrap();
        assert_eq!(sel_inst.as_group().unwrap().now_selected(), "fb-group");

        let mut s = sel_inst
            .dial_stream(&cancel, &Socksaddr::from_socket_addr(echo_addr))
            .await
            .unwrap();
        s.write_all(b"xray-lazy-fb").await.unwrap();
        let mut reply = [0u8; 12];
        s.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"xray-lazy-fb");

        socks_in_inst.close().await.unwrap();
    }

    #[tokio::test]
    async fn test_warp_masque_h2_over_socks_tls_detour_with_fqdn_dns() {
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD as B64;

        let echo_addr = spawn_tcp_echo().await;
        let (ctx, reg) = make_test_ctx();
        let cancel = CancelToken::new();

        // 1. Spawn a SOCKS5-over-TLS proxy server to exercise `SOCKSOutboundOptions.tls`!
        let socks_plain_port = alloc_free_port();
        let socks_in: InboundOption = serde_json::from_value(serde_json::json!({
            "type": "socks",
            "tag": "socks-plain",
            "listen": "127.0.0.1",
            "listen_port": socks_plain_port
        }))
        .unwrap();
        let socks_in_inst = build_inbound(&socks_in, &ctx).unwrap();
        socks_in_inst
            .start_stage(StartStage::Start, &cancel)
            .await
            .unwrap();

        let socks_tls_cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let socks_tls_acceptor = {
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let srv_cfg = rustls::ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![socks_tls_cert.cert.der().clone()],
                    rustls_pki_types::PrivateKeyDer::Pkcs8(
                        rustls_pki_types::PrivatePkcs8KeyDer::from(
                            socks_tls_cert.key_pair.serialize_der(),
                        ),
                    ),
                )
                .unwrap();
            tokio_rustls::TlsAcceptor::from(Arc::new(srv_cfg))
        };
        let socks_tls_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socks_tls_port = socks_tls_lis.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = socks_tls_lis.accept().await {
                let acc = socks_tls_acceptor.clone();
                tokio::spawn(async move {
                    if let Ok(mut tls_s) = acc.accept(tcp).await {
                        if let Ok(mut upstream) =
                            tokio::net::TcpStream::connect(("127.0.0.1", socks_plain_port)).await
                        {
                            let _ = tokio::io::copy_bidirectional(&mut tls_s, &mut upstream).await;
                        }
                    }
                });
            }
        });

        let socks_tls_out: OutboundOption = serde_json::from_value(serde_json::json!({
            "type": "socks",
            "tag": "socks-tls",
            "server": "127.0.0.1",
            "server_port": socks_tls_port,
            "tls": {
                "enabled": true,
                "server_name": "localhost",
                "insecure": true
            }
        }))
        .unwrap();
        let socks_tls_inst = build_outbound(&socks_tls_out, &ctx).unwrap();
        reg.insert(Arc::clone(&socks_tls_inst));

        // 2. Spawn a mock Cloudflare WARP MASQUE HTTP/2 edge verifying `cf-connect-proto: cf-connect-ip`
        // and serving L3 IP packets + hijacked UDP DNS (`echo.warp.test` -> `127.0.0.1`)!
        let edge_kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let edge_spki_b64 = B64.encode(edge_kp.public_key_der());
        let edge_cert = rcgen::CertificateParams::default()
            .self_signed(&edge_kp)
            .unwrap();
        let edge_acceptor = {
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let mut srv_cfg = rustls::ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![edge_cert.der().clone()],
                    rustls_pki_types::PrivateKeyDer::Pkcs8(
                        rustls_pki_types::PrivatePkcs8KeyDer::from(edge_kp.serialize_der()),
                    ),
                )
                .unwrap();
            srv_cfg.alpn_protocols = vec![b"h2".to_vec()];
            tokio_rustls::TlsAcceptor::from(Arc::new(srv_cfg))
        };

        let edge_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let edge_addr = edge_lis.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = edge_lis.accept().await {
                let acc = edge_acceptor.clone();
                tokio::spawn(async move {
                    let Ok(tls_s) = acc.accept(tcp).await else {
                        return;
                    };
                    let Ok((masque_conn, req)) = connect_ip::accept_h2(tls_s).await else {
                        return;
                    };
                    assert_eq!(req.method(), http::Method::CONNECT);
                    assert_eq!(req.uri().to_string(), "cloudflareaccess.com:443");
                    assert_eq!(
                        req.headers()
                            .get("cf-connect-proto")
                            .and_then(|v| v.to_str().ok()),
                        Some("cf-connect-ip")
                    );

                    // Bridge server-side `ConnectIpConn` into a `VirtualWire` + `sing_tun::Go` stack
                    let wire = sing_tun::VirtualWire::pair(1280);
                    let pfx = sing_tun::IpPrefix::new(
                        std::net::IpAddr::V4(std::net::Ipv4Addr::new(172, 16, 0, 1)),
                        24,
                    )
                    .unwrap();
                    let tun_opts = sing_tun::Options {
                        inet4_address: vec![pfx],
                        mtu: 1280,
                        dns_mode: sing_tun::DNS_MODE_HIJACK.to_string(),
                        ..Default::default()
                    };
                    struct EdgeHandler(SocketAddr);
                    #[async_trait]
                    impl sing_tun::sing_compat::AsyncTunHandler for EdgeHandler {
                        fn judge_flow(
                            &self,
                            protocol: u8,
                            _src: SocketAddr,
                            dst: SocketAddr,
                            _first_packet: &[u8],
                        ) -> sing_tun::FlowVerdict {
                            if protocol == 17 && dst.port() == 53 {
                                sing_tun::FlowVerdict {
                                    action: sing_tun::FlowAction::HijackDNS,
                                    ..Default::default()
                                }
                            } else {
                                sing_tun::FlowVerdict::default()
                            }
                        }
                        async fn handle_tcp_connection(
                            &self,
                            _c: CancelToken,
                            mut s: BoxStream,
                            _src: Socksaddr,
                            _dst: Socksaddr,
                        ) -> io::Result<()> {
                            let mut remote = tokio::net::TcpStream::connect(self.0).await?;
                            let _ = tokio::io::copy_bidirectional(&mut s, &mut remote).await;
                            Ok(())
                        }
                        async fn handle_udp_connection(
                            &self,
                            _c: CancelToken,
                            conn: ArcPacketConn,
                            _src: Socksaddr,
                            _dst: Socksaddr,
                        ) -> io::Result<()> {
                            let mut pbuf = sing::PacketBuf::new_packet();
                            if let Ok(peer) = conn.read_packet(&mut pbuf).await {
                                let reply = sing::PacketBuf::from_slice_with_headroom(
                                    conn.front_headroom(),
                                    pbuf.as_slice(),
                                    conn.rear_headroom(),
                                );
                                let _ = conn.write_packet(reply, &peer).await;
                            }
                            Ok(())
                        }
                        async fn handle_dns_packet(
                            &self,
                            payload: Vec<u8>,
                            _src: Socksaddr,
                            dst: Socksaddr,
                            writer: Arc<dyn sing_tun::PacketWriter>,
                        ) {
                            use sing_box_dns::wire::{DnsMessage, DnsRdata, DnsRecord, QTYPE_A};
                            if let Ok(mut msg) = DnsMessage::decode(&payload) {
                                msg.is_response = true;
                                msg.recursion_available = true;
                                if let Some(q) = msg.questions.first().cloned() {
                                    if q.qtype == QTYPE_A {
                                        msg.answers.push(DnsRecord {
                                            name: q.name,
                                            rtype: QTYPE_A,
                                            rclass: 1,
                                            ttl: 60,
                                            rdata: DnsRdata::A(std::net::Ipv4Addr::new(
                                                198, 51, 100, 42,
                                            )),
                                        });
                                    }
                                }
                                let ans = msg.encode();
                                let tun_src = sing_tun::sing_compat::to_tun_socksaddr(&dst);
                                let _ = writer.write_packet(&ans, &tun_src);
                            }
                        }
                    }
                    let mut st_opts =
                        sing_tun::StackOptions::new(Arc::clone(&wire.a) as Arc<dyn sing_tun::Tun>, tun_opts);
                    st_opts.handler = Some(sing_tun::sing_compat::TokioHandlerBridge::new(
                        tokio::runtime::Handle::current(),
                        Arc::new(EdgeHandler(echo_addr)),
                    ));
                    let stack = sing_tun::Go::new(st_opts).unwrap();
                    sing_tun::Stack::start(stack.as_ref()).unwrap();

                    let tun_tx = Arc::clone(&wire.b);
                    let mc_tx = masque_conn.clone();
                    tokio::spawn(async move {
                        loop {
                            let pkt_res = std::future::poll_fn(|cx| {
                                tun_tx.register_waker(cx.waker());
                                match tun_tx.read_inbound_batch(1, 0, 0) {
                                    Ok(mut pkts) if !pkts.is_empty() => {
                                        std::task::Poll::Ready(Ok(pkts.remove(0).as_slice().to_vec()))
                                    }
                                    Ok(_) => std::task::Poll::Pending,
                                    Err(e) => std::task::Poll::Ready(Err(e)),
                                }
                            })
                            .await;
                            let Ok(mut pkt) = pkt_res else { break };
                            if mc_tx.write_packet(&mut pkt).await.is_err() {
                                break;
                            }
                        }
                    });

                    let mut buf = vec![0u8; 65535];
                    while let Ok(n) = masque_conn.read_packet(&mut buf, true).await {
                        if n > 0 && wire.b.send_outbound_packets(&[&buf[..n]]).is_err() {
                            break;
                        }
                    }
                    let _ = sing_tun::Stack::close(stack.as_ref());
                });
            }
        });

        // 3. Build `WarpEndpoint` (`Extra Security` chain parity: `mode: "masque"`, `detour: "socks-tls"`)
        let client_kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let client_priv_b64 = B64.encode(client_kp.serialize_der());
        let warp_ep_opt: EndpointOption = serde_json::from_value(serde_json::json!({
            "type": "warp",
            "tag": "Extra Security · WARP · MASQUE §hide§",
            "mode": "masque",
            "detour": "socks-tls",
            "server": "127.0.0.1",
            "server_port": edge_addr.port(),
            "mtu": 1280,
            "masque": {
                "enabled": true,
                "vhttp": "h2",
                "device": {
                    "private_key": client_priv_b64,
                    "endpoint_public_key": edge_spki_b64,
                    "ipv4": "172.16.0.2",
                    "endpoint_h2_v4": format!("127.0.0.1:{}", edge_addr.port())
                }
            }
        }))
        .unwrap();
        let warp_ep = build_endpoint(&warp_ep_opt, &ctx).unwrap();

        // 4. Dial an UNRESOLVED FQDN (`echo.warp.test:<port>`) over BOTH TCP and UDP through `WarpEndpoint`!
        let fqdn_dst = Socksaddr::from_host_port("echo.warp.test", echo_addr.port());
        let mut stream = warp_ep.dial_stream(&cancel, &fqdn_dst).await.unwrap();
        stream.write_all(b"warp-masque-h2-fqdn-ok!").await.unwrap();
        let mut echoed = [0u8; 23];
        stream.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"warp-masque-h2-fqdn-ok!");

        let pkt_conn = warp_ep.listen_packet(&cancel, &fqdn_dst).await.unwrap();
        pkt_conn
            .write_packet(
                sing::PacketBuf::from_slice_with_headroom(
                    pkt_conn.front_headroom(),
                    b"warp-udp-fqdn-ok!",
                    pkt_conn.rear_headroom(),
                ),
                &fqdn_dst,
            )
            .await
            .unwrap();
        let mut udp_rx = sing::PacketBuf::new_packet();
        let _peer = pkt_conn.read_packet(&mut udp_rx).await.unwrap();
        assert_eq!(udp_rx.as_slice(), b"warp-udp-fqdn-ok!");
        pkt_conn.close().await.unwrap();

        warp_ep.close().await.unwrap();
        socks_in_inst.close().await.unwrap();
    }
}
