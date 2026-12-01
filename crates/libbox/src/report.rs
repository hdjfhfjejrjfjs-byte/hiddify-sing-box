//! Diagnostic report directory pruning and sensitive PII/secret scrubbing
//! (`experimental/libbox/h_report.go` & `h_report_sanitize_rust.go` parity).

use std::fs;
use std::io;
use std::path::Path;

pub use hiddify_net::sanitize::sanitize_report_text;

pub const MAX_REPORTS: usize = 32;
pub const MAX_REPORTS_SIZE_BYTES: u64 = 64 << 20; // 64 MiB

pub const CRASH_REPORTS_DIR: &str = "crash_reports";
pub const OOM_REPORTS_DIR: &str = "oom_reports";
pub const POWER_REPORTS_DIR: &str = "power_reports";

pub fn is_sensitive_report_file(name: &str) -> bool {
    name == "configuration.json" || name.ends_with(".connections.json")
}

pub fn is_text_report_file(name: &str) -> bool {
    Path::new(name)
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| {
            ext.eq_ignore_ascii_case("log")
                || ext.eq_ignore_ascii_case("txt")
                || ext.eq_ignore_ascii_case("json")
        })
}

pub fn directory_size(path: &Path) -> u64 {
    let Ok(entries) = fs::read_dir(path) else {
        return 0;
    };
    let mut total = 0u64;
    for entry in entries.filter_map(Result::ok) {
        let p = entry.path();
        if p.is_dir() {
            total = total.saturating_add(directory_size(&p));
        } else if let Ok(meta) = entry.metadata() {
            total = total.saturating_add(meta.len());
        }
    }
    total
}

/// Prunes the oldest timestamped report subdirectories past `MAX_REPORTS` or `MAX_REPORTS_SIZE_BYTES`,
/// always preserving the newest report directory (`h_report.go` parity).
pub fn prune_reports(reports_dir: &Path) {
    let Ok(entries) = fs::read_dir(reports_dir) else {
        return;
    };
    let mut names: Vec<String> = entries
        .filter_map(Result::ok)
        .filter(|e| e.path().is_dir())
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    if names.len() <= 1 {
        return;
    }
    names.sort();

    let sizes: Vec<u64> = names
        .iter()
        .map(|n| directory_size(&reports_dir.join(n)))
        .collect();
    let mut total_size: u64 = sizes.iter().sum();

    for i in 0..(names.len() - 1) {
        if names.len() - i <= MAX_REPORTS && total_size <= MAX_REPORTS_SIZE_BYTES {
            break;
        }
        let _ = fs::remove_dir_all(reports_dir.join(&names[i]));
        total_size = total_size.saturating_sub(sizes[i]);
    }
}

pub fn prune_all_reports(working_path: &Path) {
    for sub in [CRASH_REPORTS_DIR, OOM_REPORTS_DIR, POWER_REPORTS_DIR] {
        prune_reports(&working_path.join(sub));
    }
}

/// Copies a report tree from `source_dir` into `dest_dir`. When `sanitize == true`, drops
/// `configuration.json` and `*.connections.json` completely and scrubs IPs, domains, MACs,
/// emails, proxy links, and `key=value` secrets in all `.log`, `.txt`, and `.json` files.
pub fn export_sanitized_report_dir(
    source_dir: &Path,
    dest_dir: &Path,
    sanitize: bool,
) -> io::Result<()> {
    let meta = fs::metadata(source_dir)?;
    if !meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "report source path must be a directory",
        ));
    }
    fs::create_dir_all(dest_dir)?;
    copy_dir_recursive(source_dir, dest_dir, sanitize)
}

fn copy_dir_recursive(src: &Path, dst: &Path, sanitize: bool) -> io::Result<()> {
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let p = entry.path();
        let Some(fname) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        if p.is_dir() {
            let sub_dst = dst.join(&fname);
            fs::create_dir_all(&sub_dst)?;
            copy_dir_recursive(&p, &sub_dst, sanitize)?;
        } else {
            if sanitize && is_sensitive_report_file(&fname) {
                continue;
            }
            let raw = fs::read(&p)?;
            let out_bytes = if sanitize && is_text_report_file(&fname) {
                sanitize_report_text(&raw)
            } else {
                raw
            };
            fs::write(dst.join(&fname), out_bytes)?;
        }
    }
    Ok(())
}
