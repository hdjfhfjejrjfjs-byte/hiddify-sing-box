#![forbid(unsafe_code)]

//! Pure-Rust `sing-box` CLI (`run`, `check`, `format`, `version`, `generate`, `rule-set`, `tools`)
//! with multi-file/directory JSONC config merging, `SIGHUP` live `hot_reload`, and clean shutdown.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use base64::Engine as _;
use bytes::Bytes;
use clap::{Args, Parser, Subcommand};
use http::Request;
use http_body_util::{BodyExt, Empty};
use hyper_util::rt::TokioIo;
use rand::RngCore;
use serde_json::Value;
use sing::{CancelToken, Dialer, Socksaddr, SystemDialer};
use sing_box::Box as SingBox;
use sing_box_option::Options;
use sing_box_option::badoption::strip_jsonc;
use sing_box_option::route::PlainRuleSetCompat;
use sing_box_route::ruleset::{compile_plain_ruleset_to_srs, decompile_srs_to_plain_ruleset};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use url::Url;

const VERSION_STR: &str = env!("CARGO_PKG_VERSION");

#[derive(Parser, Debug)]
#[command(name = "sing-box", version = VERSION_STR, about = "Pure-Rust universal proxy platform (hiddify-sing-box)")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Args, Debug, Clone, Default)]
struct ConfigFlags {
    /// Configuration file path(s) (repeatable; defaults to `config.json` when omitted)
    #[arg(short = 'c', long = "config")]
    configs: Vec<PathBuf>,

    /// Configuration directory path(s) whose `.json`/`.jsonc` files are merged lexicographically
    #[arg(short = 'C', long = "config-directory")]
    config_dirs: Vec<PathBuf>,

    /// Working directory to switch into before loading configs
    #[arg(short = 'D', long = "directory")]
    directory: Option<PathBuf>,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Run the `sing-box` service (`SIGHUP` triggers live `hot_reload`, `SIGINT`/`SIGTERM` stops)
    Run(ConfigFlags),

    /// Validate configuration files and construct `Box` without opening network sockets
    Check(ConfigFlags),

    /// Format JSON/JSONC configuration files cleanly
    Format {
        #[command(flatten)]
        cfg: ConfigFlags,

        /// Write formatted JSON back to the file(s) in-place instead of stdout
        #[arg(short = 'w', long = "write")]
        write: bool,
    },

    /// Print version & runtime build metadata
    Version {
        /// Print only the bare semantic version string
        #[arg(short = 'n', long = "name")]
        name_only: bool,
    },

    /// Cryptographic keypair, UUID, and random token generators
    Generate {
        #[command(subcommand)]
        sub: GenerateCommand,
    },

    /// Binary `.srs` rule-set compiler and decompiler
    #[command(name = "rule-set")]
    RuleSet {
        #[command(subcommand)]
        sub: RuleSetCommand,
    },

    /// Network diagnostic utilities (`fetch`, `connect`)
    Tools {
        #[command(subcommand)]
        sub: ToolsCommand,
    },
}

#[derive(Subcommand, Debug)]
enum GenerateCommand {
    /// Generate a random RFC 4122 UUIDv4
    Uuid,
    /// Generate cryptographically random bytes
    Rand {
        /// Number of random bytes
        length: usize,
        /// Output hex instead of base64
        #[arg(long)]
        hex: bool,
        /// Output URL-safe unpadded base64
        #[arg(long = "base64")]
        base64_flag: bool,
    },
    /// Generate an X25519 `PrivateKey` / `PublicKey` pair for REALITY (URL-safe unpadded base64)
    #[command(name = "reality-keypair")]
    RealityKeypair,
    /// Generate an X25519 `PrivateKey` / `PublicKey` pair for WireGuard (standard padded base64)
    #[command(name = "wg-keypair")]
    WgKeypair,
    /// Generate a self-signed ECDSA P-256 TLS certificate and private key PEM pair
    #[command(name = "tls-keypair")]
    TlsKeypair {
        /// Server domain or IP SAN
        server_name: String,
    },
}

#[derive(Subcommand, Debug)]
enum RuleSetCommand {
    /// Compile a JSON/JSONC source rule-set into `.srs` binary format
    Compile {
        /// Source `.json` path
        input: PathBuf,
        /// Output `.srs` path (defaults to `<input_stem>.srs`)
        #[arg(short = 'o', long = "output")]
        output: Option<PathBuf>,
    },
    /// Decompile a `.srs` binary rule-set back into formatted JSON
    Decompile {
        /// Binary `.srs` path
        input: PathBuf,
        /// Output `.json` path (defaults to `<input_stem>.json`)
        #[arg(short = 'o', long = "output")]
        output: Option<PathBuf>,
    },
}

#[derive(Subcommand, Debug)]
enum ToolsCommand {
    /// Perform an HTTP(S) GET via a configured outbound (or direct system dialer)
    Fetch {
        url: String,
        #[command(flatten)]
        cfg: ConfigFlags,
        #[arg(short = 'o', long = "outbound", default_value = "")]
        outbound: String,
    },
    /// Establish a bidirectional TCP stream to `host:port` bridged to stdin/stdout
    Connect {
        target: String,
        #[command(flatten)]
        cfg: ConfigFlags,
        #[arg(short = 'o', long = "outbound", default_value = "")]
        outbound: String,
    },
}

fn collect_config_paths(flags: &ConfigFlags) -> Result<Vec<PathBuf>, String> {
    if let Some(ref dir) = flags.directory {
        std::env::set_current_dir(dir)
            .map_err(|e| format!("failed to chdir to {}: {e}", dir.display()))?;
    }
    let mut paths: Vec<PathBuf> = flags.configs.clone();
    for d in &flags.config_dirs {
        let mut dir_files: Vec<PathBuf> = fs::read_dir(d)
            .map_err(|e| format!("read config-directory {}: {e}", d.display()))?
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                p.extension()
                    .and_then(|s| s.to_str())
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("json") || ext.eq_ignore_ascii_case("jsonc"))
            })
            .collect();
        dir_files.sort();
        paths.extend(dir_files);
    }
    if paths.is_empty() {
        paths.push(PathBuf::from("config.json"));
    }
    Ok(paths)
}

fn merge_json_values(base: &mut Value, overlay: Value) {
    match (base, overlay) {
        (Value::Object(b_map), Value::Object(o_map)) => {
            for (k, v) in o_map {
                match b_map.get_mut(&k) {
                    Some(existing) => merge_json_values(existing, v),
                    None => {
                        b_map.insert(k, v);
                    }
                }
            }
        }
        (Value::Array(b_arr), Value::Array(o_arr)) => {
            b_arr.extend(o_arr);
        }
        (b_slot, o_val) => {
            *b_slot = o_val;
        }
    }
}

fn load_merged_options(flags: &ConfigFlags) -> Result<Options, String> {
    let paths = collect_config_paths(flags)?;
    if paths.len() == 1 {
        let raw = fs::read(&paths[0])
            .map_err(|e| format!("read {}: {e}", paths[0].display()))?;
        return Options::from_jsonc_slice(&raw).map_err(|e| format!("{}: {e}", paths[0].display()));
    }
    let mut merged = Value::Object(serde_json::Map::new());
    for p in &paths {
        let raw = fs::read(p).map_err(|e| format!("read {}: {e}", p.display()))?;
        let clean = strip_jsonc(&raw).map_err(|e| format!("{}: {e}", p.display()))?;
        let val: Value = serde_json::from_slice(&clean)
            .map_err(|e| format!("parse {}: {e}", p.display()))?;
        merge_json_values(&mut merged, val);
    }
    let bytes = serde_json::to_vec(&merged).map_err(|e| e.to_string())?;
    Options::from_jsonc_slice(&bytes).map_err(|e| e.to_string())
}

async fn run_cmd(flags: ConfigFlags) -> Result<(), String> {
    let options = load_merged_options(&flags)?;
    let instance = SingBox::new(options)?;
    instance.start().await?;

    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigint = signal(SignalKind::interrupt()).map_err(|e| e.to_string())?;
        let mut sigterm = signal(SignalKind::terminate()).map_err(|e| e.to_string())?;
        let mut sighup = signal(SignalKind::hangup()).map_err(|e| e.to_string())?;

        loop {
            tokio::select! {
                _ = sigint.recv() => break,
                _ = sigterm.recv() => break,
                _ = sighup.recv() => {
                    match load_merged_options(&flags) {
                        Ok(new_opts) => {
                            if let Err(e) = instance.hot_reload(&new_opts).await {
                                eprintln!("WARN hot-reload failed: {e}");
                            }
                        }
                        Err(e) => eprintln!("WARN reload config parse failed: {e}"),
                    }
                }
            }
        }
    }

    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }

    instance.close().await?;
    Ok(())
}

fn format_cmd(cfg: ConfigFlags, write_in_place: bool) -> Result<(), String> {
    let paths = collect_config_paths(&cfg)?;
    for p in paths {
        let raw = fs::read(&p).map_err(|e| format!("read {}: {e}", p.display()))?;
        let opts = Options::from_jsonc_slice(&raw).map_err(|e| format!("{}: {e}", p.display()))?;
        let formatted = serde_json::to_string_pretty(&opts).map_err(|e| e.to_string())? + "\n";
        if write_in_place {
            fs::write(&p, formatted.as_bytes())
                .map_err(|e| format!("write {}: {e}", p.display()))?;
        } else {
            print!("{formatted}");
        }
    }
    Ok(())
}

fn generate_cmd(sub: GenerateCommand) -> Result<(), String> {
    match sub {
        GenerateCommand::Uuid => {
            println!("{}", uuid::Uuid::new_v4());
        }
        GenerateCommand::Rand {
            length,
            hex: as_hex,
            base64_flag: _,
        } => {
            let mut buf = vec![0u8; length];
            rand::thread_rng().fill_bytes(&mut buf);
            if as_hex {
                println!("{}", hex::encode(&buf));
            } else {
                println!("{}", base64::engine::general_purpose::STANDARD.encode(&buf));
            }
        }
        GenerateCommand::RealityKeypair => {
            let mut sk_bytes = [0u8; 32];
            rand::thread_rng().fill_bytes(&mut sk_bytes);
            let secret = x25519_dalek::StaticSecret::from(sk_bytes);
            let public = x25519_dalek::PublicKey::from(&secret);
            let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
            println!("PrivateKey: {}", b64.encode(secret.to_bytes()));
            println!("PublicKey: {}", b64.encode(public.as_bytes()));
        }
        GenerateCommand::WgKeypair => {
            let mut sk_bytes = [0u8; 32];
            rand::thread_rng().fill_bytes(&mut sk_bytes);
            let secret = x25519_dalek::StaticSecret::from(sk_bytes);
            let public = x25519_dalek::PublicKey::from(&secret);
            let b64 = base64::engine::general_purpose::STANDARD;
            println!("PrivateKey: {}", b64.encode(secret.to_bytes()));
            println!("PublicKey: {}", b64.encode(public.as_bytes()));
        }
        GenerateCommand::TlsKeypair { server_name } => {
            let ck = rcgen::generate_simple_self_signed(vec![server_name])
                .map_err(|e| format!("generate cert: {e}"))?;
            print!("{}", ck.key_pair.serialize_pem());
            print!("{}", ck.cert.pem());
        }
    }
    Ok(())
}

fn default_swapped_ext(input: &Path, new_ext: &str) -> PathBuf {
    let mut out = input.to_path_buf();
    out.set_extension(new_ext);
    out
}

fn ruleset_cmd(sub: RuleSetCommand) -> Result<(), String> {
    match sub {
        RuleSetCommand::Compile { input, output } => {
            let raw = fs::read(&input).map_err(|e| format!("read {}: {e}", input.display()))?;
            let clean = strip_jsonc(&raw)?;
            let plain: PlainRuleSetCompat = serde_json::from_slice(&clean)
                .map_err(|e| format!("parse rule-set {}: {e}", input.display()))?;
            let srs = compile_plain_ruleset_to_srs(&plain, None)?;
            let out_path = output.unwrap_or_else(|| default_swapped_ext(&input, "srs"));
            fs::write(&out_path, &srs)
                .map_err(|e| format!("write {}: {e}", out_path.display()))?;
        }
        RuleSetCommand::Decompile { input, output } => {
            let raw = fs::read(&input).map_err(|e| format!("read {}: {e}", input.display()))?;
            let plain = decompile_srs_to_plain_ruleset(&raw)?;
            let json = serde_json::to_string_pretty(&plain).map_err(|e| e.to_string())? + "\n";
            let out_path = output.unwrap_or_else(|| default_swapped_ext(&input, "json"));
            fs::write(&out_path, json.as_bytes())
                .map_err(|e| format!("write {}: {e}", out_path.display()))?;
        }
    }
    Ok(())
}

async fn resolve_tool_dialer(
    cfg: &ConfigFlags,
    outbound_tag: &str,
) -> Result<(Option<SingBox>, std::sync::Arc<dyn Dialer>), String> {
    if cfg.configs.is_empty() && cfg.config_dirs.is_empty() {
        return Ok((None, std::sync::Arc::new(SystemDialer::default())));
    }
    let opts = load_merged_options(cfg)?;
    let b = SingBox::new(opts)?;
    b.pre_start().await?;
    let ob = if outbound_tag.is_empty() {
        b.outbound_manager()
            .default_outbound()
            .ok_or_else(|| "no default outbound".to_string())?
    } else {
        b.outbound_manager()
            .outbound(outbound_tag)
            .ok_or_else(|| format!("outbound not found: {outbound_tag}"))?
    };
    let dialer = ob as std::sync::Arc<dyn Dialer>;
    Ok((Some(b), dialer))
}

async fn tools_cmd(sub: ToolsCommand) -> Result<(), String> {
    let cancel = CancelToken::new();
    match sub {
        ToolsCommand::Fetch { url, cfg, outbound } => {
            let parsed = Url::parse(&url).map_err(|e| format!("invalid url: {e}"))?;
            let host = parsed.host_str().ok_or("url missing host")?.to_string();
            let is_https = parsed.scheme().eq_ignore_ascii_case("https");
            let port = parsed.port_or_known_default().unwrap_or(if is_https { 443 } else { 80 });
            let mut dest = Socksaddr::parse(&host);
            dest.port = port;
            let (maybe_box, dialer) = resolve_tool_dialer(&cfg, &outbound).await?;
            let tcp = dialer
                .dial_stream(&cancel, &dest)
                .await
                .map_err(|e| e.to_string())?;
            let stream: sing::BoxStream = if is_https {
                let tls_opts = sing_box_option::tls::OutboundTLSOptions {
                    enabled: true,
                    server_name: host.clone(),
                    alpn: vec!["http/1.1".to_string()].into(),
                    ..Default::default()
                };
                let connector = sing_box_common::tls::build_client_tls(&host, &tls_opts)?
                    .ok_or("tls connector unavailable")?;
                let tls_s = connector
                    .connect(&cancel, tcp)
                    .await
                    .map_err(|e| format!("tls handshake: {e}"))?;
                tls_s as sing::BoxStream
            } else {
                tcp
            };
            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
                .await
                .map_err(|e| e.to_string())?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            let path_and_q = match parsed.query() {
                Some(q) => format!("{}?{q}", parsed.path()),
                None => parsed.path().to_string(),
            };
            let req = Request::builder()
                .method("GET")
                .uri(if path_and_q.is_empty() { "/" } else { &path_and_q })
                .header("Host", &host)
                .header("User-Agent", format!("sing-box/{VERSION_STR}"))
                .body(Empty::<Bytes>::new())
                .map_err(|e| e.to_string())?;
            let resp = sender.send_request(req).await.map_err(|e| e.to_string())?;
            let body = resp
                .into_body()
                .collect()
                .await
                .map_err(|e| e.to_string())?
                .to_bytes();
            std::io::stdout()
                .write_all(&body)
                .map_err(|e| e.to_string())?;
            if let Some(b) = maybe_box {
                let _ = b.close().await;
            }
        }
        ToolsCommand::Connect {
            target,
            cfg,
            outbound,
        } => {
            let dest = Socksaddr::parse(&target);
            let (maybe_box, dialer) = resolve_tool_dialer(&cfg, &outbound).await?;
            let stream = dialer
                .dial_stream(&cancel, &dest)
                .await
                .map_err(|e| e.to_string())?;
            let (mut rd, mut wr) = tokio::io::split(stream);
            let mut stdin = tokio::io::stdin();
            let mut stdout = tokio::io::stdout();
            let c2s = async {
                let mut buf = [0u8; 8192];
                while let Ok(n) = stdin.read(&mut buf).await {
                    if n == 0 || wr.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            };
            let s2c = async {
                let mut buf = [0u8; 8192];
                while let Ok(n) = rd.read(&mut buf).await {
                    if n == 0 || stdout.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                    let _ = stdout.flush().await;
                }
            };
            tokio::select! {
                _ = c2s => {}
                _ = s2c => {}
            }
            if let Some(b) = maybe_box {
                let _ = b.close().await;
            }
        }
    }
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let res = match cli.command {
        Commands::Run(flags) => run_cmd(flags).await,
        Commands::Check(flags) => load_merged_options(&flags)
            .and_then(|opts| SingBox::new(opts).map(|_| ())),
        Commands::Format { cfg, write } => format_cmd(cfg, write),
        Commands::Version { name_only } => {
            if name_only {
                println!("{VERSION_STR}");
            } else {
                println!("sing-box version {VERSION_STR}\nEnvironment: pure-rust (tokio + rustls/ring + rama-boring)\nOS/Arch: {}/{}", std::env::consts::OS, std::env::consts::ARCH);
            }
            Ok(())
        }
        Commands::Generate { sub } => generate_cmd(sub),
        Commands::RuleSet { sub } => ruleset_cmd(sub),
        Commands::Tools { sub } => tools_cmd(sub).await,
    };

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("FATAL {err}");
            ExitCode::FAILURE
        }
    }
}
