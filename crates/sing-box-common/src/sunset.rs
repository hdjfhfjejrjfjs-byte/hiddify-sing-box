//! Sunset compatibility path tracking (`hiddify/sunset/sunset.go` `ce5a7ba17` parity).
//!
//! When a client update changes defaults in a way that breaks older servers, a compatibility path
//! ships silently (`since`), warns users of servers still relying on it (`warn_from`), and retires
//! automatically on `remove_at` even on clients that have not been updated.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use parking_lot::{Mutex, RwLock};

/// A compatibility path kept until `remove_at_unix`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SunsetChange {
    /// Stable `snake_case` identifier shown to the app for localized warnings.
    pub id: &'static str,
    /// UTC Unix timestamp (seconds) when the compatibility path shipped.
    pub since_unix: i64,
    /// UTC Unix timestamp (seconds) from which the app warns users of servers needing the path.
    pub warn_from_unix: i64,
    /// UTC Unix timestamp (seconds) at which the compatibility path turns off automatically.
    pub remove_at_unix: i64,
}

impl SunsetChange {
    /// Reports whether the compatibility path may still be taken at `now_unix`.
    pub const fn enabled(&self, now_unix: i64) -> bool {
        now_unix < self.remove_at_unix
    }

    /// Reports whether users of a server relying on this path are warned at `now_unix`.
    /// Stays `true` after `remove_at_unix` to explain why the server stopped working.
    pub const fn warns(&self, now_unix: i64) -> bool {
        now_unix >= self.warn_from_unix
    }
}

/// Converts a UTC `(year, month, day)` date at 00:00:00Z into Unix epoch seconds.
pub const fn utc_date_unix(year: i64, month: u32, day: u32) -> i64 {
    // Howard Hinnant civil-from-days inverse algorithm (proleptic Gregorian calendar).
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + (day as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + (doe as i64) - 719_468;
    days * 86_400
}

pub fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// REALITY outbound without `key_share` defaults to `"auto"` until `2027-03-15`, warning from
/// `2027-02-05` (`hiddify/hiddify-app#2456`, `240cee695` parity).
pub const REALITY_CLASSICAL_KEY_SHARE: SunsetChange = SunsetChange {
    id: "reality_classical_key_share",
    since_unix: utc_date_unix(2026, 12, 5),
    warn_from_unix: utc_date_unix(2027, 2, 5),
    remove_at_unix: utc_date_unix(2027, 3, 15),
};

/// All active sunset changes (`sunset.Changes`).
pub const CHANGES: &[SunsetChange] = &[REALITY_CLASSICAL_KEY_SHARE];

type ProbeFn = Arc<dyn Fn() -> bool + Send + Sync>;

struct SunsetProbe {
    change: SunsetChange,
    uses: ProbeFn,
}

/// Collects compatibility-path probes registered by components of one outbound.
#[derive(Default)]
pub struct SunsetSubject {
    probes: Mutex<Vec<SunsetProbe>>,
}

impl SunsetSubject {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn watch(&self, change: SunsetChange, uses: impl Fn() -> bool + Send + Sync + 'static) {
        self.probes.lock().push(SunsetProbe {
            change,
            uses: Arc::new(uses),
        });
    }

    /// Returns each change currently relied upon, once, in first-watch order.
    pub fn using(&self) -> Vec<SunsetChange> {
        let probes: Vec<(SunsetChange, ProbeFn)> = self
            .probes
            .lock()
            .iter()
            .map(|p| (p.change, Arc::clone(&p.uses)))
            .collect();
        let mut out = Vec::new();
        for (change, uses) in probes {
            if !out.contains(&change) && uses() {
                out.push(change);
            }
        }
        out
    }

    /// Returns the changes from `using()` whose warning period has started at `now_unix`.
    pub fn warnings(&self, now_unix: i64) -> Vec<SunsetChange> {
        self.using()
            .into_iter()
            .filter(|c| c.warns(now_unix))
            .collect()
    }
}

/// Per-outbound registry of `SunsetSubject`s (`adapter/outbound/h_sunset.go` parity).
#[derive(Default)]
pub struct SunsetRegistry {
    subjects: RwLock<HashMap<String, Arc<SunsetSubject>>>,
}

impl SunsetRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&self, tag: impl Into<String>, subject: Arc<SunsetSubject>) {
        self.subjects.write().insert(tag.into(), subject);
    }

    pub fn remove(&self, tag: &str) {
        self.subjects.write().remove(tag);
    }

    pub fn warnings(&self, tag: &str, now_unix: i64) -> Vec<SunsetChange> {
        let subject = self.subjects.read().get(tag).cloned();
        subject.map(|s| s.warnings(now_unix)).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[test]
    fn test_sunset_changes_dates_and_subject() {
        for c in CHANGES {
            assert!(!c.id.is_empty());
            assert!(c.since_unix < c.warn_from_unix);
            assert!(c.warn_from_unix < c.remove_at_unix);
        }
        assert!(REALITY_CLASSICAL_KEY_SHARE.enabled(REALITY_CLASSICAL_KEY_SHARE.since_unix));
        assert!(!REALITY_CLASSICAL_KEY_SHARE.warns(REALITY_CLASSICAL_KEY_SHARE.since_unix));
        assert!(REALITY_CLASSICAL_KEY_SHARE.warns(REALITY_CLASSICAL_KEY_SHARE.warn_from_unix));
        assert!(REALITY_CLASSICAL_KEY_SHARE.enabled(REALITY_CLASSICAL_KEY_SHARE.remove_at_unix - 1));
        assert!(!REALITY_CLASSICAL_KEY_SHARE.enabled(REALITY_CLASSICAL_KEY_SHARE.remove_at_unix));
        assert!(REALITY_CLASSICAL_KEY_SHARE.warns(REALITY_CLASSICAL_KEY_SHARE.remove_at_unix + 86_400));

        let subj = SunsetSubject::new();
        let active = Arc::new(AtomicBool::new(false));
        let active_cl = Arc::clone(&active);
        subj.watch(REALITY_CLASSICAL_KEY_SHARE, move || {
            active_cl.load(Ordering::Acquire)
        });
        assert!(subj.using().is_empty());
        active.store(true, Ordering::Release);
        assert_eq!(subj.using(), vec![REALITY_CLASSICAL_KEY_SHARE]);
        assert!(subj
            .warnings(REALITY_CLASSICAL_KEY_SHARE.warn_from_unix - 1)
            .is_empty());
        assert_eq!(
            subj.warnings(REALITY_CLASSICAL_KEY_SHARE.warn_from_unix),
            vec![REALITY_CLASSICAL_KEY_SHARE]
        );
    }
}
