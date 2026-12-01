# Pure-Rust core and libbox

[فارسی](pure-rust-core.fa.md) · [All Hiddify features](../index.md)

`hiddify-sing-box` and its entire ecosystem of external protocol, transport, DNS and TUN libraries
run as a 100% pure-Rust Cargo workspace on Tokio async I/O, with zero Go runtime, zero CGO bridge,
and zero OpenSSL 3 dependency.

## Why use it

Running a full proxy engine inside mobile packet-tunnel extensions (such as iOS NetworkExtension
with its strict 50 MB memory ceiling) and multi-gigabit servers exposes fundamental limits in a
garbage-collected Go + CGO hybrid:

- **Predictable memory without GC spikes:** Rust's deterministic ownership eliminates GC pause
  headroom and duplicate CGO boundary copies, keeping large profiles within mobile memory limits.
- **Single async scheduler:** All TCP streams, UDP packet connections, TUN stacks (`sing-tun`),
  multiplexers (`sing-mux`), QUIC tunnels (`quinn`), and background monitors share one cooperative
  Tokio runtime instead of waking OS threads per packet hand-off.
- **Conflict-free TLS stack:** Standard TLS 1.2/1.3, REALITY, ACME and QUIC run on `rustls` (`ring`),
  while browser fingerprint emulation (`uTLS`) and `sing-openvpn` share `rama-boring` (BoringSSL),
  eliminating OpenSSL C symbol collisions across mobile and desktop builds.

## How it gets past filtering

The Rust core preserves 100% JSON/JSONC configuration and wire-protocol compatibility with every
anti-censorship protocol, transport, DNS mode and TLS trick in Hiddify: REALITY (including ML-KEM-768
hybrid key share and fragmentation), TLS fragment and tricks, XHTTP, mKCP, XDRIVE, finalmask,
VLESS encryption, WARP (WireGuard, AmneziaWG 3.1 and MASQUE with endpoint/noise scanning), Psiphon,
Sudoku, Mieru, TrustTunnel, DNSTT, MasterDNS, Soar, GooseRelay, Call tunnel, Bond, NaiveProxy, Tor,
OpenConnect, OpenVPN, Tailscale and DNSCrypt.

## How it works

The workspace is organized into 16 crates with `#![forbid(unsafe_code)]` across the core engine:

- **`sing-box-option`:** Full JSON and comment-aware JSONC parser/serializer for all upstream v1.15
  and Hiddify options, including `hinvalid` graceful degradation and `hlazy` outbound/endpoint specs.
- **`sing-box-common`:** Shared adapter traits (`Lifecycle`, `Inbound`, `Outbound`, `Endpoint`,
  `Router`), dialer pipeline (`tls_fragment`, `tls_tricks`, `finalmask`, PROXY protocol), dual-engine
  TLS (`rustls` + `rama-boring`, REALITY client/server, ECH, ACME), security analyzer and
  `MonitoringHub` (`KeepTopController`, URL testing, IPv6 capability learning).
- **`sing-box-dns`:** Full DNS router and client supporting UDP, TCP, DoT, DoH, DoQ, HTTP/3, Hosts
  (`sslip.io`), FakeIP, DHCP, mDNS, SDNS (DNSCrypt), `group` (`fastest`/`failover`/`sticky`),
  `multi` (HMRD), `bypass_if_failed` and outbound-aware IPv6 suppression.
- **`sing-box-route`:** Rule/rule-set engine (`.srs` v1–v5 compiler/decompiler, succinct domain and
  AdGuard matchers, `IpSet`), stream/packet protocol sniffing, FakeIP unmapping, DNS hijacking and
  connection tracking.
- **`sing-box-transport`:** All V2Ray and Hiddify transports (`ws`, `http`, `grpc`, `httpupgrade`,
  `quic`, `xhttp`, `kcp`, `xdrive`, `raw`), `simple-obfs` and multiplex (`smux`, `yamux`, `h2mux`,
  `rmux`).
- **`sing-box-protocol`:** All 26 inbounds, 35 outbounds, 6 outbound groups (`selector`, `urltest`,
  `balancer`, `fallback`, `hlazy`, `hinvalid`) and 11 endpoints.
- **`sing-box`:** Top-level `Box` 4-stage lifecycle engine, topological `HotReload` (`IsTunChanged`,
  dependency dirty-flag propagation, port reuse, selector preservation), Clash REST/WS controller,
  V2Ray HTTP/2 gRPC stats server, `redb` persistent `CacheFile`, background services and `clap` CLI.
- **`libbox`:** Native Rust host SDK (`SetupOptions`, `PlatformInterface`, `BoxService`,
  `StartedService`, `CommandServer`/`CommandClient` IPC over Unix socket or TCP, profile wire codecs
  and PII-scrubbing report exporter) for `hiddify-core` and mobile/desktop apps.

## Configuration

Existing JSON and JSONC configurations load unchanged:

```json
{
  "log": { "level": "info" },
  "inbounds": [
    { "type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 2080 }
  ],
  "outbounds": [
    { "type": "direct", "tag": "direct" }
  ]
}
```

| Crate / Binary | Role | Entry point |
|---|---|---|
| `sing-box` (CLI) | Standalone daemon, config validator, formatter, key generator and `.srs` tool | `cargo run -p sing-box -- run -c config.json` |
| `sing_box::Box` | Embeddable async runtime with atomic `hot_reload` and `is_tun_changed` | `sing_box::Box::new(options)` |
| `libbox` | Mobile/desktop `StartedService` + `CommandServer` IPC + report scrubber | `libbox::BoxService::new(json, platform)` |

### Notes

- On Unix, sending `SIGHUP` to `sing-box run` reloads the configuration in place via `Box::hot_reload`
  without dropping unchanged connections or re-opening unchanged listeners.
- Persistent state (`experimental.cache_file`) is stored in a pure-Rust `redb` ACID database; if an
  older BoltDB `cache.db` file is encountered on upgrade, it is recreated automatically.

## See also

- [Lazy outbounds and keep top](groups/keep-top.en.md)
- [Monitoring](groups/monitoring.en.md)
- [App considerations](../app_considerations.md)
