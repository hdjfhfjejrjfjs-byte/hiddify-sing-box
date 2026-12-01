//! Persistent `redb` cache store (`experimental/cachefile`) storing group selections,
//! Clash mode, FakeIP mappings, DNS response cache, WARP/MASQUE device profiles, RDRC,
//! and Hiddify `edge-scanner` compact scorebooks.

use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use redb::{Database, TableDefinition};
use sing_box_option::CacheFileOptions;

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
    db: Database,
    path: PathBuf,
    cache_id: String,
    store_fakeip: bool,
    store_dns: bool,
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
        let mut attempts = 0u8;
        let db = loop {
            match Database::create(&path) {
                Ok(db) => break db,
                Err(redb::DatabaseError::DatabaseAlreadyOpen) if attempts < 20 => {
                    attempts += 1;
                    std::thread::sleep(std::time::Duration::from_millis(10));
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
                    break Database::create(&path).map_err(|e| io::Error::other(e.to_string()))?;
                }
            }
        };

        // Ensure all tables exist up-front
        let write_txn = db.begin_write().map_err(|e| io::Error::other(e.to_string()))?;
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

        Ok(Arc::new(Self {
            db,
            path,
            cache_id: opts.cache_id.clone(),
            store_fakeip: opts.store_fakeip,
            store_dns: opts.store_dns,
            store_rdrc: opts.store_rdrc,
            store_warp: opts.store_warp_config.unwrap_or(true),
            store_masque: opts.store_masque_config.unwrap_or(true),
        }))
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
        let rtxn = self.db.begin_read().ok()?;
        let tbl = rtxn.open_table(TABLE_SELECTED).ok()?;
        tbl.get(key.as_str()).ok()?.map(|v| v.value().to_string())
    }

    pub fn store_selected(&self, group_tag: &str, selected_tag: &str) -> io::Result<()> {
        let key = self.scoped_key(group_tag);
        let wtxn = self
            .db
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
        let rtxn = self.db.begin_read().ok()?;
        let tbl = rtxn.open_table(TABLE_MODE).ok()?;
        tbl.get(key.as_str()).ok()?.map(|v| v.value().to_string())
    }

    pub fn store_mode(&self, mode: &str) -> io::Result<()> {
        let key = self.scoped_key("mode");
        let wtxn = self
            .db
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
        let wtxn = self
            .db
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
        let rtxn = self.db.begin_read().ok()?;
        let tbl = rtxn.open_table(TABLE_FAKEIP_BY_IP).ok()?;
        tbl.get(ikey.as_str()).ok()?.map(|v| v.value().to_string())
    }

    pub fn load_warp_profile(&self, unique_id: &str) -> Option<Vec<u8>> {
        if !self.store_warp {
            return None;
        }
        let rtxn = self.db.begin_read().ok()?;
        let tbl = rtxn.open_table(TABLE_WARP_PROFILES).ok()?;
        tbl.get(unique_id).ok()?.map(|v| v.value().to_vec())
    }

    pub fn save_warp_profile(&self, unique_id: &str, payload: &[u8]) -> io::Result<()> {
        if !self.store_warp {
            return Ok(());
        }
        let wtxn = self
            .db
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
        let rtxn = self.db.begin_read().ok()?;
        let tbl = rtxn.open_table(TABLE_MASQUE_PROFILES).ok()?;
        tbl.get(unique_id).ok()?.map(|v| v.value().to_vec())
    }

    pub fn save_masque_profile(&self, unique_id: &str, payload: &[u8]) -> io::Result<()> {
        if !self.store_masque {
            return Ok(());
        }
        let wtxn = self
            .db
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

    pub fn load_edge_scanner_blob(&self, key: &str) -> Option<Vec<u8>> {
        let rtxn = self.db.begin_read().ok()?;
        let tbl = rtxn.open_table(TABLE_EDGE_SCANNER).ok()?;
        tbl.get(key).ok()?.map(|v| v.value().to_vec())
    }

    pub fn save_edge_scanner_blob(&self, key: &str, blob: &[u8]) -> io::Result<()> {
        let wtxn = self
            .db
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

    pub fn load_dns_cache(&self, key: &str) -> Option<Vec<u8>> {
        if !self.store_dns {
            return None;
        }
        let k = self.scoped_key(key);
        let rtxn = self.db.begin_read().ok()?;
        let tbl = rtxn.open_table(TABLE_DNS_CACHE).ok()?;
        tbl.get(k.as_str()).ok()?.map(|v| v.value().to_vec())
    }

    pub fn save_dns_cache(&self, key: &str, wire: &[u8]) -> io::Result<()> {
        if !self.store_dns {
            return Ok(());
        }
        let k = self.scoped_key(key);
        let wtxn = self
            .db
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

    pub fn save_rdrc(&self, transport_qname_qtype: &str, ttl_secs: u64) -> io::Result<()> {
        if !self.store_rdrc {
            return Ok(());
        }
        let expires = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() + ttl_secs)
            .unwrap_or(0);
        let k = self.scoped_key(transport_qname_qtype);
        let wtxn = self
            .db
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
        let Ok(rtxn) = self.db.begin_read() else {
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
