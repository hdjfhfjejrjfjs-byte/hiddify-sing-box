use std::collections::VecDeque;
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::time::SystemTime;

use parking_lot::Mutex;
use sing::Logger as SingLogger;
use sing_box_option::LogOptions;
use tokio::sync::broadcast;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum LogLevel {
    Trace = 0,
    Debug = 1,
    #[default]
    Info = 2,
    Warn = 3,
    Error = 4,
    Fatal = 5,
    Panic = 6,
}

impl LogLevel {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "trace" => Ok(Self::Trace),
            "debug" => Ok(Self::Debug),
            "" | "info" => Ok(Self::Info),
            "warn" | "warning" => Ok(Self::Warn),
            "error" => Ok(Self::Error),
            "fatal" => Ok(Self::Fatal),
            "panic" => Ok(Self::Panic),
            other => Err(format!("unknown log level: {other}")),
        }
    }

    pub const fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Trace,
            1 => Self::Debug,
            2 => Self::Info,
            3 => Self::Warn,
            4 => Self::Error,
            5 => Self::Fatal,
            _ => Self::Panic,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Trace => "TRACE",
            Self::Debug => "DEBUG",
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Error => "ERROR",
            Self::Fatal => "FATAL",
            Self::Panic => "PANIC",
        }
    }

    pub const fn clash_str(self) -> &'static str {
        match self {
            Self::Trace | Self::Debug => "debug",
            Self::Info => "info",
            Self::Warn => "warning",
            Self::Error | Self::Fatal | Self::Panic => "error",
        }
    }
}

impl fmt::Display for LogLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogEntry {
    pub timestamp_unix_ms: u64,
    pub level: LogLevel,
    pub tag: String,
    pub message: String,
}

impl LogEntry {
    pub fn format_line(&self, with_timestamp: bool) -> String {
        let ts = if with_timestamp {
            let secs = self.timestamp_unix_ms / 1000;
            let ms = self.timestamp_unix_ms % 1000;
            format!("+{secs}.{ms:03} ")
        } else {
            String::new()
        };
        if self.tag.is_empty() {
            format!("{ts}{} {}", self.level, self.message)
        } else {
            format!("{ts}{} [{}] {}", self.level, self.tag, self.message)
        }
    }
}

/// Observable log factory supporting dynamic hot-reloadable `set_level`, ring-buffer history,
/// and `tokio::sync::broadcast` live streaming for Clash API `/logs` and `libbox`.
pub struct ObservableLogFactory {
    disabled: AtomicBool,
    level: AtomicU8,
    timestamp: bool,
    file: Mutex<Option<File>>,
    write_stderr: bool,
    ring: Mutex<VecDeque<LogEntry>>,
    ring_cap: usize,
    tx: broadcast::Sender<LogEntry>,
}

impl ObservableLogFactory {
    pub fn from_options(options: Option<&LogOptions>) -> io::Result<Arc<Self>> {
        Self::build(options, true)
    }

    pub fn new_in_memory(level: LogLevel) -> Arc<Self> {
        let (tx, _) = broadcast::channel(512);
        Arc::new(Self {
            disabled: AtomicBool::new(false),
            level: AtomicU8::new(level as u8),
            timestamp: false,
            file: Mutex::new(None),
            write_stderr: false,
            ring: Mutex::new(VecDeque::with_capacity(256)),
            ring_cap: 256,
            tx,
        })
    }

    pub fn build(options: Option<&LogOptions>, write_stderr_default: bool) -> io::Result<Arc<Self>> {
        let default_opts = LogOptions::default();
        let opts = options.unwrap_or(&default_opts);
        let level = LogLevel::parse(&opts.level)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;

        let (file, write_stderr) = if opts.disabled {
            (None, false)
        } else if !opts.output.is_empty() && opts.output != "stdout" && opts.output != "stderr" {
            if let Some(parent) = std::path::Path::new(&opts.output)
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
            {
                let _ = std::fs::create_dir_all(parent);
            }
            let f = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&opts.output)?;
            (Some(f), false)
        } else {
            (None, write_stderr_default)
        };

        let (tx, _) = broadcast::channel(1024);
        Ok(Arc::new(Self {
            disabled: AtomicBool::new(opts.disabled),
            level: AtomicU8::new(level as u8),
            timestamp: opts.timestamp,
            file: Mutex::new(file),
            write_stderr,
            ring: Mutex::new(VecDeque::with_capacity(512)),
            ring_cap: 512,
            tx,
        }))
    }

    pub fn level(&self) -> LogLevel {
        LogLevel::from_u8(self.level.load(Ordering::Acquire))
    }

    pub fn set_level(&self, level: LogLevel) {
        self.level.store(level as u8, Ordering::Release);
    }

    pub fn set_level_str(&self, level_str: &str) -> Result<(), String> {
        let parsed = LogLevel::parse(level_str)?;
        self.set_level(parsed);
        Ok(())
    }

    pub fn subscribe(&self) -> broadcast::Receiver<LogEntry> {
        self.tx.subscribe()
    }

    pub fn recent_entries(&self) -> Vec<LogEntry> {
        self.ring.lock().iter().cloned().collect()
    }

    pub fn logger(self: &Arc<Self>, tag: impl Into<String>) -> ContextLogger {
        ContextLogger {
            factory: Arc::clone(self),
            tag: tag.into(),
        }
    }

    pub fn emit(&self, level: LogLevel, tag: &str, message: String) {
        if self.disabled.load(Ordering::Acquire) {
            return;
        }
        if level < self.level() {
            return;
        }
        let now_ms = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let entry = LogEntry {
            timestamp_unix_ms: now_ms,
            level,
            tag: tag.to_string(),
            message,
        };
        {
            let mut ring = self.ring.lock();
            if ring.len() >= self.ring_cap {
                ring.pop_front();
            }
            ring.push_back(entry.clone());
        }
        let _ = self.tx.send(entry.clone());

        let line = entry.format_line(self.timestamp);
        if let Some(ref mut f) = *self.file.lock() {
            let _ = writeln!(f, "{line}");
            let _ = f.flush();
            if level >= LogLevel::Warn {
                let _ = writeln!(io::stderr(), "{line}");
            }
        } else if self.write_stderr || level >= LogLevel::Warn {
            let _ = writeln!(io::stderr(), "{line}");
        }
    }
}

#[derive(Clone)]
pub struct ContextLogger {
    factory: Arc<ObservableLogFactory>,
    tag: String,
}

impl ContextLogger {
    pub fn nop() -> Self {
        let fac = ObservableLogFactory::new_in_memory(LogLevel::Error);
        fac.disabled.store(true, Ordering::Release);
        Self {
            factory: fac,
            tag: String::new(),
        }
    }

    pub fn with_tag(&self, tag: impl Into<String>) -> Self {
        Self {
            factory: Arc::clone(&self.factory),
            tag: tag.into(),
        }
    }

    pub fn factory(&self) -> &Arc<ObservableLogFactory> {
        &self.factory
    }

    pub fn trace(&self, msg: impl Into<String>) {
        self.factory.emit(LogLevel::Trace, &self.tag, msg.into());
    }

    pub fn debug(&self, msg: impl Into<String>) {
        self.factory.emit(LogLevel::Debug, &self.tag, msg.into());
    }

    pub fn info(&self, msg: impl Into<String>) {
        self.factory.emit(LogLevel::Info, &self.tag, msg.into());
    }

    pub fn warn(&self, msg: impl Into<String>) {
        self.factory.emit(LogLevel::Warn, &self.tag, msg.into());
    }

    pub fn error(&self, msg: impl Into<String>) {
        self.factory.emit(LogLevel::Error, &self.tag, msg.into());
    }
}

impl SingLogger for ContextLogger {
    fn log(&self, level: sing::LogLevel, _conn_id: Option<u64>, message: &str) {
        let mapped = match level {
            sing::LogLevel::Trace => LogLevel::Trace,
            sing::LogLevel::Debug => LogLevel::Debug,
            sing::LogLevel::Info => LogLevel::Info,
            sing::LogLevel::Warn => LogLevel::Warn,
            sing::LogLevel::Error => LogLevel::Error,
            sing::LogLevel::Fatal => LogLevel::Fatal,
            sing::LogLevel::Panic => LogLevel::Panic,
        };
        self.factory.emit(mapped, &self.tag, message.to_string());
    }
}
