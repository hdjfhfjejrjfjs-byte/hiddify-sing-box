use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use hmrd_multi_resolver_dns::{
    LbStrategy, Manager, Options as HmrdOptions, PoolPacketConn, parse_resolver_url,
};
use sing::{CancelToken, Dialer};
use sing_box_option::badoption::SmartPoolOptions;

/// Built-in public recursive resolvers expanded when `"auto"` is present in `resolvers`.
pub const BUILTIN_AUTO_RESOLVERS: &[&str] = &[
    "8.8.8.8:53",
    "8.8.4.4:53",
    "1.1.1.1:53",
    "1.0.0.1:53",
    "9.9.9.9:53",
    "149.112.112.112:53",
    "208.67.222.222:53",
    "208.67.220.220:53",
    "4.2.2.1:53",
    "4.2.2.2:53",
];

/// Shared multi-resolver smart DNS pool used by `dnstt`, `masterdns`, and `soar` outbounds.
pub struct SmartResolverPool {
    manager: Arc<Manager>,
}

impl SmartResolverPool {
    pub fn build(
        pool_opts: Option<&SmartPoolOptions>,
        raw_resolvers: &[String],
        dialer: Option<Arc<dyn Dialer>>,
    ) -> io::Result<Arc<Self>> {
        let mut hmrd = HmrdOptions::default();
        if let Some(p) = pool_opts {
            if !p.load_balance.is_empty() {
                hmrd.load_balance = LbStrategy::from_label(&p.load_balance);
            }
            if let Some(d) = p.deadline.as_duration() {
                hmrd.default_deadline = d;
            }
            if let Some(pa) = p.per_attempt.as_duration() {
                hmrd.default_resolver_timeout = pa;
            }
            if let Some(pi) = p.probe_interval.as_duration() {
                hmrd.probe_interval = pi;
            }
            if p.down_after > 0 {
                hmrd.down_after_failures = p.down_after as usize;
            }
            if p.duplicate != 0 {
                hmrd.spread_count = p.duplicate as isize;
            }
        }

        let manager = Manager::new(hmrd);
        let mut expanded = Vec::new();
        if raw_resolvers.is_empty() {
            expanded.extend(BUILTIN_AUTO_RESOLVERS.iter().map(|s| (*s).to_string()));
        } else {
            for r in raw_resolvers {
                if r.trim().eq_ignore_ascii_case("auto") {
                    expanded.extend(BUILTIN_AUTO_RESOLVERS.iter().map(|s| (*s).to_string()));
                } else if !r.trim().is_empty() {
                    expanded.push(r.trim().to_string());
                }
            }
        }

        let mut added = 0usize;
        for entry in expanded {
            let mut cfg = parse_resolver_url(&entry)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
            cfg.dialer = dialer.clone();
            manager
                .add_resolver(cfg)
                .map_err(|e| io::Error::other(e.to_string()))?;
            added += 1;
        }
        if added == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "smart_pool has no valid resolvers",
            ));
        }

        Ok(Arc::new(Self { manager }))
    }

    pub async fn start_local_udp(
        pool_opts: Option<&SmartPoolOptions>,
        raw_resolvers: &[String],
        dialer: Option<Arc<dyn Dialer>>,
    ) -> io::Result<(Arc<Self>, SocketAddr)> {
        let mut hmrd = HmrdOptions::default();
        if let Some(p) = pool_opts {
            if !p.load_balance.is_empty() {
                hmrd.load_balance = LbStrategy::from_label(&p.load_balance);
            }
            if let Some(d) = p.deadline.as_duration() {
                hmrd.default_deadline = d;
            } else {
                hmrd.default_deadline = Duration::from_secs(5);
            }
            if let Some(pa) = p.per_attempt.as_duration() {
                hmrd.default_resolver_timeout = pa;
            }
            if let Some(pi) = p.probe_interval.as_duration() {
                hmrd.probe_interval = pi;
            }
            if p.down_after > 0 {
                hmrd.down_after_failures = p.down_after as usize;
            }
            if p.duplicate != 0 {
                hmrd.spread_count = p.duplicate as isize;
            }
        }

        let (manager, local_addr) = Manager::start_local(hmrd)
            .await
            .map_err(|e| io::Error::other(e.to_string()))?;

        let mut expanded = Vec::new();
        if raw_resolvers.is_empty() {
            expanded.extend(BUILTIN_AUTO_RESOLVERS.iter().map(|s| (*s).to_string()));
        } else {
            for r in raw_resolvers {
                if r.trim().eq_ignore_ascii_case("auto") {
                    expanded.extend(BUILTIN_AUTO_RESOLVERS.iter().map(|s| (*s).to_string()));
                } else if !r.trim().is_empty() {
                    expanded.push(r.trim().to_string());
                }
            }
        }
        for entry in expanded {
            let mut cfg = parse_resolver_url(&entry)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
            cfg.dialer = dialer.clone();
            manager
                .add_resolver(cfg)
                .map_err(|e| io::Error::other(e.to_string()))?;
        }

        Ok((Arc::new(Self { manager }), local_addr))
    }

    pub fn manager(&self) -> &Arc<Manager> {
        &self.manager
    }

    pub fn packet_conn(&self) -> Arc<PoolPacketConn> {
        self.manager.packet_conn()
    }

    pub async fn resolve(&self, cancel: &CancelToken, query: &[u8]) -> io::Result<Vec<u8>> {
        self.manager
            .resolve(cancel, query)
            .await
            .map_err(|e| io::Error::other(e.to_string()))
    }

    pub fn close(&self) {
        self.manager.close();
    }
}
