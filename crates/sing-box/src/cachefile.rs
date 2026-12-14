//! Persistent `redb` cache store (`experimental/cachefile`) storing group selections,
//! Clash mode, FakeIP mappings, DNS response cache, WARP/MASQUE device profiles, RDRC,
//! and Hiddify `edge-scanner` compact scorebooks.

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock, Weak};
use std::time::{SystemTime, UNIX_EPOCH};

use parking_lot::{Mutex, RwLock};
use redb::{Database, ReadableTable, TableDefinition};
use sing_box_option::CacheFileOptions;

static OPEN_CACHE_DBS: OnceLock<Mutex<HashMap<PathBuf, Weak<Database>>>> = OnceLock::new();

fn open_cache_registry() -> &'static Mutex<HashMap<PathBuf, Weak<Database>>> {
    OPEN_CACHE_DBS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn canonical_db_key(path: &Path) -> PathBuf {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return canon;
    }
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    }
}

const TABLE_SELECTED: TableDefinition<&str, &str> = TableDefinition::new("selected");
const TABLE_MODE: TableDefinition<&str, &str> = TableDefinition::new("clash_mode");
const TABLE_FAKEIP_BY_DOMAIN: TableDefinition<&str, &str> =
    TableDefinition::new("fakeip_by_domain");
const TABLE_FAKEIP_BY_IP: TableDefinition<&str, &str> = TableDefinition::new("fakeip_by_ip");
const TABLE_DNS_CACHE: TableDefinition<&str, &[u8]> = TableDefinition::new("dns_cache");
const TABLE_WARP_PROFILES: TableDefinition<&str, &[u8]> = TableDefinition::new("warp_profiles");
const TABLE_MASQUE_PROFILES: TableDefinition<&str, &[u8]> = TableDefinition::new("masque_profiles");
const TABLE_EDGE_SCANNER: TableDefinition<&str, &[u8]> = TableDefinition::new("edge_scanner");
const TABLE_RDRC: TableDefinition<&str, u64> = TableDefinition::new("rdrc");

pub struct CacheFile {
    db: RwLock<Option<Arc<Database>>>,
    path: PathBuf,
    cache_id: String,
    store_fakeip: bool,
    store_dns: AtomicBool,
    store_rdrc: bool,
    store_warp: bool,
    store_masque: bool,
}

impl CacheFile {
    pub fn open(opts: &CacheFileOptions) -> io::Result<Arc<Self>> {
        let path = if opts.path.is_empty() {
            PathBuf::from("cache.db")
        } else {
            PathBuf::from(&opts.path)
        };
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let key_path = canonical_db_key(&path);

        let arc_db = {
            let mut reg = open_cache_registry().lock();
            reg.retain(|_, w| w.strong_count() > 0);
            if let Some(existing) = reg.get(&key_path).and_then(|w| w.upgrade()) {
                existing
            } else {
                let mut attempts = 0u8;
                let db = loop {
                    match Database::create(&path) {
                        Ok(db) => break db,
                        Err(redb::DatabaseError::DatabaseAlreadyOpen) if attempts < 30 => {
                            attempts += 1;
                            std::thread::sleep(std::time::Duration::from_millis(15));
                        }
                        Err(redb::DatabaseError::DatabaseAlreadyOpen) => {
                            return Err(io::Error::new(
                                io::ErrorKind::WouldBlock,
                                format!("cache database already open: {}", path.display()),
                            ));
                        }
                        Err(_) => {
                            // Corrupt or incompatible legacy BoltDB cache file: recreate cleanly
                            let _ = std::fs::remove_file(&path);
                            break Database::create(&path)
                                .map_err(|e| io::Error::other(e.to_string()))?;
                        }
                    }
                };

                // Ensure all tables exist up-front
                let write_txn = db
                    .begin_write()
                    .map_err(|e| io::Error::other(e.to_string()))?;
                {
                    let _ = write_txn.open_table(TABLE_SELECTED);
                    let _ = write_txn.open_table(TABLE_MODE);
                    let _ = write_txn.open_table(TABLE_FAKEIP_BY_DOMAIN);
                    let _ = write_txn.open_table(TABLE_FAKEIP_BY_IP);
                    let _ = write_txn.open_table(TABLE_DNS_CACHE);
                    let _ = write_txn.open_table(TABLE_WARP_PROFILES);
                    let _ = write_txn.open_table(TABLE_MASQUE_PROFILES);
                    let _ = write_txn.open_table(TABLE_EDGE_SCANNER);
                    let _ = write_txn.open_table(TABLE_RDRC);
                }
                write_txn
                    .commit()
                    .map_err(|e| io::Error::other(e.to_string()))?;

                let shared = Arc::new(db);
                let actual_key = canonical_db_key(&path);
                reg.insert(actual_key, Arc::downgrade(&shared));
                shared
            }
        };

        Ok(Arc::new(Self {
            db: RwLock::new(Some(arc_db)),
            path,
            cache_id: opts.cache_id.clone(),
            store_fakeip: opts.store_fakeip,
            store_dns: AtomicBool::new(opts.store_dns),
            store_rdrc: opts.store_rdrc,
            store_warp: opts.store_warp_config.unwrap_or(true),
            store_masque: opts.store_masque_config.unwrap_or(true),
        }))
    }

    /// Deterministically releases this instance's handle to the underlying `redb::Database`
    /// (`experimental/cachefile/cache.go:Close` parity).
    pub fn close(&self) {
        *self.db.write() = None;
    }

    fn db_handle(&self) -> io::Result<Arc<Database>> {
        self.db
            .read()
            .clone()
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "cache database is closed"))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn scoped_key(&self, raw: &str) -> String {
        if self.cache_id.is_empty() {
            raw.to_string()
        } else {
            format!("{}:{raw}", self.cache_id)
        }
    }

    pub fn load_selected(&self, group_tag: &str) -> Option<String> {
        let key = self.scoped_key(group_tag);
        let db = self.db_handle().ok()?;
        let rtxn = db.begin_read().ok()?;
        let tbl = rtxn.open_table(TABLE_SELECTED).ok()?;
        tbl.get(key.as_str()).ok()?.map(|v| v.value().to_string())
    }

    pub fn store_selected(&self, group_tag: &str, selected_tag: &str) -> io::Result<()> {
        let key = self.scoped_key(group_tag);
        let db = self.db_handle()?;
        let wtxn = db
            .begin_write()
            .map_err(|e| io::Error::other(e.to_string()))?;
        {
            let mut tbl = wtxn
                .open_table(TABLE_SELECTED)
                .map_err(|e| io::Error::other(e.to_string()))?;
            tbl.insert(key.as_str(), selected_tag)
                .map_err(|e| io::Error::other(e.to_string()))?;
        }
        wtxn.commit().map_err(|e| io::Error::other(e.to_string()))
    }

    pub fn load_mode(&self) -> Option<String> {
        let key = self.scoped_key("mode");
        let db = self.db_handle().ok()?;
        let rtxn = db.begin_read().ok()?;
        let tbl = rtxn.open_table(TABLE_MODE).ok()?;
        tbl.get(key.as_str()).ok()?.map(|v| v.value().to_string())
    }

    pub fn store_mode(&self, mode: &str) -> io::Result<()> {
        let key = self.scoped_key("mode");
        let db = self.db_handle()?;
        let wtxn = db
            .begin_write()
            .map_err(|e| io::Error::other(e.to_string()))?;
        {
            let mut tbl = wtxn
                .open_table(TABLE_MODE)
                .map_err(|e| io::Error::other(e.to_string()))?;
            tbl.insert(key.as_str(), mode)
                .map_err(|e| io::Error::other(e.to_string()))?;
        }
        wtxn.commit().map_err(|e| io::Error::other(e.to_string()))
    }

    pub fn store_fakeip_mapping(&self, domain: &str, ip: IpAddr) -> io::Result<()> {
        if !self.store_fakeip {
            return Ok(());
        }
        let dkey = self.scoped_key(domain);
        let ip_str = ip.to_string();
        let ikey = self.scoped_key(&ip_str);
        let db = self.db_handle()?;
        let wtxn = db
            .begin_write()
            .map_err(|e| io::Error::other(e.to_string()))?;
        {
            let mut by_dom = wtxn
                .open_table(TABLE_FAKEIP_BY_DOMAIN)
                .map_err(|e| io::Error::other(e.to_string()))?;
            by_dom
                .insert(dkey.as_str(), ip_str.as_str())
                .map_err(|e| io::Error::other(e.to_string()))?;
            let mut by_ip = wtxn
                .open_table(TABLE_FAKEIP_BY_IP)
                .map_err(|e| io::Error::other(e.to_string()))?;
            by_ip
                .insert(ikey.as_str(), domain)
                .map_err(|e| io::Error::other(e.to_string()))?;
        }
        wtxn.commit().map_err(|e| io::Error::other(e.to_string()))
    }

    pub fn lookup_fakeip_domain(&self, ip: IpAddr) -> Option<String> {
        if !self.store_fakeip {
            return None;
        }
        let ikey = self.scoped_key(&ip.to_string());
        let db = self.db_handle().ok()?;
        let rtxn = db.begin_read().ok()?;
        let tbl = rtxn.open_table(TABLE_FAKEIP_BY_IP).ok()?;
        tbl.get(ikey.as_str()).ok()?.map(|v| v.value().to_string())
    }

    pub fn load_warp_profile(&self, unique_id: &str) -> Option<Vec<u8>> {
        if !self.store_warp {
            return None;
        }
        let db = self.db_handle().ok()?;
        let rtxn = db.begin_read().ok()?;
        let tbl = rtxn.open_table(TABLE_WARP_PROFILES).ok()?;
        tbl.get(unique_id).ok()?.map(|v| v.value().to_vec())
    }

    pub fn save_warp_profile(&self, unique_id: &str, payload: &[u8]) -> io::Result<()> {
        if !self.store_warp {
            return Ok(());
        }
        let db = self.db_handle()?;
        let wtxn = db
            .begin_write()
            .map_err(|e| io::Error::other(e.to_string()))?;
        {
            let mut tbl = wtxn
                .open_table(TABLE_WARP_PROFILES)
                .map_err(|e| io::Error::other(e.to_string()))?;
            tbl.insert(unique_id, payload)
                .map_err(|e| io::Error::other(e.to_string()))?;
        }
        wtxn.commit().map_err(|e| io::Error::other(e.to_string()))
    }

    pub fn load_masque_profile(&self, unique_id: &str) -> Option<Vec<u8>> {
        if !self.store_masque {
            return None;
        }
        let db = self.db_handle().ok()?;
        let rtxn = db.begin_read().ok()?;
        let tbl = rtxn.open_table(TABLE_MASQUE_PROFILES).ok()?;
        tbl.get(unique_id).ok()?.map(|v| v.value().to_vec())
    }

    pub fn save_masque_profile(&self, unique_id: &str, payload: &[u8]) -> io::Result<()> {
        if !self.store_masque {
            return Ok(());
        }
        let db = self.db_handle()?;
        let wtxn = db
            .begin_write()
            .map_err(|e| io::Error::other(e.to_string()))?;
        {
            let mut tbl = wtxn
                .open_table(TABLE_MASQUE_PROFILES)
                .map_err(|e| io::Error::other(e.to_string()))?;
            tbl.insert(unique_id, payload)
                .map_err(|e| io::Error::other(e.to_string()))?;
        }
        wtxn.commit().map_err(|e| io::Error::other(e.to_string()))
    }
}

impl sing_box_common::adapter::WarpProfileStore for CacheFile {
    fn load_warp_profile(&self, unique_id: &str) -> Option<Vec<u8>> {
        CacheFile::load_warp_profile(self, unique_id)
    }

    fn save_warp_profile(&self, unique_id: &str, payload: &[u8]) -> io::Result<()> {
        CacheFile::save_warp_profile(self, unique_id, payload)
    }

    fn load_masque_profile(&self, unique_id: &str) -> Option<Vec<u8>> {
        CacheFile::load_masque_profile(self, unique_id)
    }

    fn save_masque_profile(&self, unique_id: &str, payload: &[u8]) -> io::Result<()> {
        CacheFile::save_masque_profile(self, unique_id, payload)
    }
}

impl CacheFile {

    pub fn load_edge_scanner_blob(&self, key: &str) -> Option<Vec<u8>> {
        let db = self.db_handle().ok()?;
        let rtxn = db.begin_read().ok()?;
        let tbl = rtxn.open_table(TABLE_EDGE_SCANNER).ok()?;
        tbl.get(key).ok()?.map(|v| v.value().to_vec())
    }

    pub fn save_edge_scanner_blob(&self, key: &str, blob: &[u8]) -> io::Result<()> {
        let db = self.db_handle()?;
        let wtxn = db
            .begin_write()
            .map_err(|e| io::Error::other(e.to_string()))?;
        {
            let mut tbl = wtxn
                .open_table(TABLE_EDGE_SCANNER)
                .map_err(|e| io::Error::other(e.to_string()))?;
            tbl.insert(key, blob)
                .map_err(|e| io::Error::other(e.to_string()))?;
        }
        wtxn.commit().map_err(|e| io::Error::other(e.to_string()))
    }

    pub fn store_dns_enabled(&self) -> bool {
        self.store_dns.load(Ordering::Acquire)
    }

    pub fn set_store_dns(&self, enabled: bool) {
        self.store_dns.store(enabled, Ordering::Release);
    }

    pub fn load_dns_cache(&self, key: &str) -> Option<Vec<u8>> {
        if !self.store_dns_enabled() {
            return None;
        }
        let k = self.scoped_key(key);
        let db = self.db_handle().ok()?;
        let rtxn = db.begin_read().ok()?;
        let tbl = rtxn.open_table(TABLE_DNS_CACHE).ok()?;
        tbl.get(k.as_str()).ok()?.map(|v| v.value().to_vec())
    }

    pub fn save_dns_cache(&self, key: &str, wire: &[u8]) -> io::Result<()> {
        if !self.store_dns_enabled() {
            return Ok(());
        }
        let k = self.scoped_key(key);
        let db = self.db_handle()?;
        let wtxn = db
            .begin_write()
            .map_err(|e| io::Error::other(e.to_string()))?;
        {
            let mut tbl = wtxn
                .open_table(TABLE_DNS_CACHE)
                .map_err(|e| io::Error::other(e.to_string()))?;
            tbl.insert(k.as_str(), wire)
                .map_err(|e| io::Error::other(e.to_string()))?;
        }
        wtxn.commit().map_err(|e| io::Error::other(e.to_string()))
    }

    /// Loads all persisted DNS cache entries scoped to this `CacheFile`'s `cache_id`.
    pub fn load_all_dns_cache(&self) -> Vec<(String, Vec<u8>)> {
        if !self.store_dns_enabled() {
            return Vec::new();
        }
        let Ok(db) = self.db_handle() else {
            return Vec::new();
        };
        let Ok(rtxn) = db.begin_read() else {
            return Vec::new();
        };
        let Ok(tbl) = rtxn.open_table(TABLE_DNS_CACHE) else {
            return Vec::new();
        };
        let Ok(iter) = tbl.iter() else {
            return Vec::new();
        };
        let prefix = if self.cache_id.is_empty() {
            None
        } else {
            Some(format!("{}:", self.cache_id))
        };
        let mut out = Vec::new();
        for entry in iter.flatten() {
            let full_key = entry.0.value();
            let raw_key = match &prefix {
                Some(p) => match full_key.strip_prefix(p.as_str()) {
                    Some(rest) => rest.to_string(),
                    None => continue,
                },
                None => full_key.to_string(),
            };
            out.push((raw_key, entry.1.value().to_vec()));
        }
        out
    }

    /// Atomically replaces all scoped DNS cache rows in one single `redb` write transaction.
    pub fn replace_all_dns_cache(&self, entries: &[(String, Vec<u8>)]) -> io::Result<()> {
        if !self.store_dns_enabled() {
            return Ok(());
        }
        let db = self.db_handle()?;
        let wtxn = db
            .begin_write()
            .map_err(|e| io::Error::other(e.to_string()))?;
        {
            let mut tbl = wtxn
                .open_table(TABLE_DNS_CACHE)
                .map_err(|e| io::Error::other(e.to_string()))?;
            let prefix = if self.cache_id.is_empty() {
                None
            } else {
                Some(format!("{}:", self.cache_id))
            };
            let existing_keys: Vec<String> = tbl
                .iter()
                .map_err(|e| io::Error::other(e.to_string()))?
                .flatten()
                .map(|(k, _)| k.value().to_string())
                .filter(|k| match &prefix {
                    Some(p) => k.starts_with(p.as_str()),
                    None => true,
                })
                .collect();
            for k in existing_keys {
                let _ = tbl.remove(k.as_str());
            }
            for (raw_key, blob) in entries {
                let scoped = self.scoped_key(raw_key);
                tbl.insert(scoped.as_str(), blob.as_slice())
                    .map_err(|e| io::Error::other(e.to_string()))?;
            }
        }
        wtxn.commit().map_err(|e| io::Error::other(e.to_string()))
    }

    /// Removes all persisted DNS cache rows scoped to this `CacheFile` (called when persistence is disabled).
    pub fn clear_dns_cache(&self) -> io::Result<()> {
        let db = self.db_handle()?;
        let wtxn = db
            .begin_write()
            .map_err(|e| io::Error::other(e.to_string()))?;
        {
            let mut tbl = wtxn
                .open_table(TABLE_DNS_CACHE)
                .map_err(|e| io::Error::other(e.to_string()))?;
            let prefix = if self.cache_id.is_empty() {
                None
            } else {
                Some(format!("{}:", self.cache_id))
            };
            let existing_keys: Vec<String> = tbl
                .iter()
                .map_err(|e| io::Error::other(e.to_string()))?
                .flatten()
                .map(|(k, _)| k.value().to_string())
                .filter(|k| match &prefix {
                    Some(p) => k.starts_with(p.as_str()),
                    None => true,
                })
                .collect();
            for k in existing_keys {
                let _ = tbl.remove(k.as_str());
            }
        }
        wtxn.commit().map_err(|e| io::Error::other(e.to_string()))
    }

    pub fn save_rdrc(&self, transport_qname_qtype: &str, ttl_secs: u64) -> io::Result<()> {
        if !self.store_rdrc {
            return Ok(());
        }
        let expires = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() + ttl_secs)
            .unwrap_or(0);
        let k = self.scoped_key(transport_qname_qtype);
        let db = self.db_handle()?;
        let wtxn = db
            .begin_write()
            .map_err(|e| io::Error::other(e.to_string()))?;
        {
            let mut tbl = wtxn
                .open_table(TABLE_RDRC)
                .map_err(|e| io::Error::other(e.to_string()))?;
            tbl.insert(k.as_str(), expires)
                .map_err(|e| io::Error::other(e.to_string()))?;
        }
        wtxn.commit().map_err(|e| io::Error::other(e.to_string()))
    }

    pub fn check_rdrc(&self, transport_qname_qtype: &str) -> bool {
        if !self.store_rdrc {
            return false;
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let k = self.scoped_key(transport_qname_qtype);
        let Ok(db) = self.db_handle() else {
            return false;
        };
        let Ok(rtxn) = db.begin_read() else {
            return false;
        };
        let Ok(tbl) = rtxn.open_table(TABLE_RDRC) else {
            return false;
        };
        tbl.get(k.as_str())
            .ok()
            .flatten()
            .is_some_and(|exp| exp.value() > now)
    }
}
