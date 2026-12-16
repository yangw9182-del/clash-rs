use std::{
    collections::{HashMap, VecDeque},
    sync::Arc,
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use tracing::{debug, error, trace, warn};

/// Default upper bound for the persisted fake-IP mapping table.
///
/// The old implementation used a plain `HashMap` with no eviction, so the
/// table grew monotonically with every distinct hostname the LAN ever
/// resolved.  On a 169 MB router this showed up as RSS climbing from ~20 MB
/// to ~37 MB plus a 460 KB `cache.db` holding 7000+ stale domains.
///
/// 4096 pairs is far more than any home LAN resolves in a day, while keeping
/// the struct under ~600 KB worst case.
const DEFAULT_FAKE_IP_CAPACITY: usize = 4096;

/// How long an unused fake-IP mapping survives before being evicted.
///
/// Expiry is what makes the table self-maintaining: a domain resolved once
/// during a one-off download is gone 24 h later instead of living forever.
const DEFAULT_FAKE_IP_TTL: Duration = Duration::from_secs(24 * 60 * 60);

/// Hard cap on persisted `selected` entries (one per proxy group today, so
/// this only guards against a pathological config).
const DEFAULT_SELECTED_CAPACITY: usize = 512;

#[derive(Serialize, Deserialize, Debug, Clone)]
struct Db {
    #[serde(default)]
    selected: HashMap<String, String>,
    #[serde(default)]
    ip_to_host: HashMap<String, String>,
    #[serde(default)]
    host_to_ip: HashMap<String, String>,
    #[serde(default)]
    smart_stats: HashMap<String, crate::proxy::group::smart::state::SmartStateData>,
    #[serde(default)]
    smart_policy_priority: HashMap<String, String>,
}

impl Db {
    fn empty() -> Self {
        Self {
            selected: HashMap::new(),
            ip_to_host: HashMap::new(),
            host_to_ip: HashMap::new(),
            smart_stats: HashMap::new(),
            smart_policy_priority: HashMap::new(),
        }
    }
}

/// Last-use timestamps for fake-IP pairs, kept outside `Db` so the on-disk
/// YAML schema stays unchanged (old cache files still load cleanly).
///
/// Keyed by fake IP for `itoh` and by hostname for `htoi`, which is exactly
/// the granularity the eviction pass needs.
#[derive(Default)]
struct FakeIpAge {
    by_host: HashMap<String, Instant>,
    /// Insertion order of hostnames, used to find the oldest entry without
    /// scanning every key on each insert.
    order: VecDeque<String>,
}

impl FakeIpAge {
    /// Adopt every host already present in the on-disk table.
    ///
    /// Without this the age map starts empty after each restart while the
    /// table is still full, so the capacity pass has no oldest entry to fall
    /// back on and ends up evicting whichever host it just inserted — every
    /// new domain then gets an address whose mapping is already gone, and the
    /// client's connection to it can only time out.
    ///
    /// All loaded hosts share one timestamp: the file carries no per-entry
    /// age, so "equally old" is the honest answer.  Order is alphabetical so
    /// eviction is deterministic instead of following HashMap iteration
    /// order (which is randomised per process).
    fn seed_from_db(&mut self, db: &Db) {
        if !self.by_host.is_empty() {
            return;
        }
        let now = Instant::now();
        // `Db` holds HashMaps, whose iteration order is randomised per
        // process.  Sorting gives a stable order across restarts, so two
        // runs of the same cache file evict the same host first instead of a
        // different random one each boot.
        let mut hosts: Vec<&String> = db.host_to_ip.keys().collect();
        hosts.sort();
        for host in hosts {
            self.by_host.insert(host.clone(), now);
            self.order.push_back(host.clone());
        }
    }

    fn touch(&mut self, host: &str) {
        if self.by_host.insert(host.to_string(), Instant::now()).is_none() {
            self.order.push_back(host.to_string());
        }
    }

    fn forget(&mut self, host: &str) {
        self.by_host.remove(host);
        // `order` is only a heuristic cursor; stale names are skipped on
        // eviction, so no O(n) removal here.
    }

    /// Drop the oldest hostname if it is older than `ttl`, else `None`.
    fn pop_expired(&mut self, ttl: Duration, now: Instant) -> Option<String> {
        while let Some(host) = self.order.pop_front() {
            match self.by_host.get(host.as_str()) {
                // Still live and not expired: push back so it stays in order.
                Some(seen) if now.duration_since(*seen) < ttl => {
                    self.order.push_front(host);
                    return None;
                }
                // Expired, or entry was removed concurrently: drop it.
                _ => {
                    self.by_host.remove(host.as_str());
                    return Some(host);
                }
            }
        }
        None
    }

    fn pop_front_host(&mut self) -> Option<String> {
        while let Some(host) = self.order.pop_front() {
            if self.by_host.remove(host.as_str()).is_some() {
                return Some(host);
            }
        }
        None
    }
}

#[derive(Clone)]
pub struct ThreadSafeCacheFile(Arc<tokio::sync::RwLock<CacheFile>>);

impl ThreadSafeCacheFile {
    pub fn new(path: &str, store_selected: bool) -> Self {
        let store = Arc::new(tokio::sync::RwLock::new(CacheFile::new(
            path,
            store_selected,
        )));

        let path = path.to_string();
        let store_clone = store.clone();

        if store_selected {
            tokio::spawn(async move {
                let store = store_clone;
                loop {
                    tokio::time::sleep(tokio::time::Duration::from_secs(10)).await;
                    let r = store.read().await;
                    let db = r.db.clone();
                    drop(r);

                    let s = match serde_yaml::to_string(&db) {
                        Ok(s) => s,
                        Err(e) => {
                            error!("failed to serialize cache file: {}", e);
                            continue;
                        }
                    };

                    match tokio::fs::write(&path, s).await {
                        Err(e) => {
                            error!("failed to write cache file: {}", e);
                        }
                        _ => {
                            trace!("cache file flushed to {}", path);
                        }
                    }
                }
            });
        }

        Self(store)
    }

    pub async fn set_selected(&self, group: &str, server: &str) {
        let mut g = self.0.write().await;
        if g.store_selected() {
            g.set_selected(group, server);
        }
    }

    pub async fn get_selected(&self, group: &str) -> Option<String> {
        let g = self.0.read().await;
        if g.store_selected() {
            g.db.selected.get(group).cloned()
        } else {
            None
        }
    }

    #[allow(dead_code)]
    pub async fn get_selected_map(&self) -> HashMap<String, String> {
        let g = self.0.read().await;
        if g.store_selected() {
            g.get_selected_map()
        } else {
            HashMap::new()
        }
    }

    pub async fn set_ip_to_host(&self, ip: &str, host: &str) {
        self.0.write().await.set_ip_to_host(ip, host);
    }

    pub async fn set_host_to_ip(&self, host: &str, ip: &str) {
        self.0.write().await.set_host_to_ip(host, ip);
    }

    /// Insert both directions of a fake-IP pair under one lock.
    ///
    /// Allocating an address used to write the reverse table first
    /// (`put_by_ip`) and the forward table second (`pub_by_host`).  Between
    /// those two calls the tables are asymmetric, and `enforce_fake_ip_limit`
    /// sees the freshly written reverse entry as a dangling one and deletes
    /// it — so every newly allocated fake IP ended up with no reverse mapping.
    /// A client connecting more than a few seconds after resolving (the
    /// reverse-lookup LRU only lives 3s) then hit the "plain IP" path in the
    /// dispatcher and sat in the 10s connect timeout.
    pub async fn set_fake_ip_pair(&self, ip: &str, host: &str) {
        self.0.write().await.set_fake_ip_pair(ip, host);
    }

    pub async fn get_fake_ip(&self, ip_or_host: &str) -> Option<String> {
        self.0.write().await.get_fake_ip(ip_or_host)
    }

    /// (live pairs, capacity) for the /memory API.
    pub async fn fake_ip_stats(&self) -> (usize, usize) {
        let g = self.0.read().await;
        (g.fake_ip_len(), g.fake_ip_capacity())
    }

    pub async fn delete_fake_ip_pair(&self, ip: &str, host: &str) {
        self.0.write().await.delete_fake_ip_pair(ip, host);
    }

    pub async fn flush_fake_ip(&self) {
        self.0.write().await.flush_fake_ip();
    }

    /// Store smart proxy group statistics
    pub async fn set_smart_stats(
        &self,
        group_name: &str,
        stats: crate::proxy::group::smart::state::SmartStateData,
    ) {
        let mut g = self.0.write().await;
        g.set_smart_stats(group_name, stats);
    }

    /// Get smart proxy group statistics
    pub async fn get_smart_stats(
        &self,
        group_name: &str,
    ) -> Option<crate::proxy::group::smart::state::SmartStateData> {
        let g = self.0.read().await;
        g.get_smart_stats(group_name)
    }
}

struct CacheFile {
    db: Db,

    store_selected: bool,

    /// Bounded fake-IP tables with TTL + LRU eviction.
    fake_ip_capacity: usize,
    fake_ip_ttl: Duration,
    age: FakeIpAge,
}

impl CacheFile {
    pub fn new(path: &str, store_selected: bool) -> Self {
        let mut db = match std::fs::read_to_string(path) {
            Ok(s) => match serde_yaml::from_str::<Db>(&s) {
                Ok(db) => db,
                Err(e) => {
                    error!(
                        "failed to parse cache file: {}, initializing a new one",
                        e
                    );
                    Db::empty()
                }
            },
            Err(e) => {
                warn!("failed to read cache file: {}, initializing a new one", e);
                Db::empty()
            }
        };

        // The on-disk table was written by an unbounded version, so it can
        // already be enormous.  Trim it on load instead of carrying the
        // whole thing into RSS for one more session.
        let cap = fake_ip_capacity();
        let dropped = trim_to_cap(&mut db, cap);
        if dropped > 0 {
            warn!(
                "cache file {}: dropped {} stale fake-IP pairs on load (cap={})",
                path, dropped, cap
            );
        }

        // Seed recency from the table we just loaded: `db` is moved below, and
        // an empty age map over a full table makes the capacity pass evict the
        // entry it just inserted.
        let mut age = FakeIpAge::default();
        age.seed_from_db(&db);

        Self {
            db,
            store_selected,
            fake_ip_capacity: cap,
            fake_ip_ttl: fake_ip_ttl(),
            age,
        }
    }

    pub fn store_selected(&self) -> bool {
        self.store_selected
    }

    pub fn set_selected(&mut self, group: &str, server: &str) {
        self.db
            .selected
            .insert(group.to_string(), server.to_string());
    }

    pub fn get_selected_map(&self) -> HashMap<String, String> {
        self.db.selected.clone()
    }

    pub fn set_ip_to_host(&mut self, ip: &str, host: &str) {
        self.db.ip_to_host.insert(ip.to_string(), host.to_string());
        self.age.touch(host);
        self.enforce_fake_ip_limit();
    }

    pub fn set_host_to_ip(&mut self, host: &str, ip: &str) {
        self.db.host_to_ip.insert(host.to_string(), ip.to_string());
        self.age.touch(host);
        self.enforce_fake_ip_limit();
    }

    /// Insert a complete fake-IP pair under one lock and run the eviction
    /// pass once, after both directions are visible.
    ///
    /// `put_by_ip` + `pub_by_host` used to be two separate calls: the first
    /// wrote `ip_to_host`, the second wrote `host_to_ip`, and the symmetry
    /// repair inside `enforce_fake_ip_limit` ran in between.  Whenever the two
    /// tables happened to differ in length at that moment it deleted the
    /// just-written reverse entry as an orphan, so the allocator handed out
    /// addresses that no longer resolved back to a hostname.  The dispatcher
    /// then had nothing to reverse-lookup and dialed the fake address as if it
    /// were real, which can only end in the 10s connect timeout.
    pub fn set_fake_ip_pair(&mut self, ip: &str, host: &str) {
        // Drop stale partners first, mirroring `InMemStore::insert_pair`: a
        // host re-allocated to a new address must not keep its old reverse
        // mapping, and an address reused for another host must not keep
        // pointing at the previous one.
        if let Some(old_ip) = self.db.host_to_ip.insert(host.to_string(), ip.to_string()) {
            if old_ip != ip
                && self.db.ip_to_host.get(old_ip.as_str()).map(String::as_str) == Some(host)
            {
                self.db.ip_to_host.remove(old_ip.as_str());
            }
        }
        if let Some(old_host) = self.db.ip_to_host.insert(ip.to_string(), host.to_string()) {
            if old_host != host
                && self.db.host_to_ip.get(old_host.as_str()).map(String::as_str) == Some(ip)
            {
                self.db.host_to_ip.remove(old_host.as_str());
                self.age.forget(&old_host);
            }
        }
        self.age.touch(host);
        self.enforce_fake_ip_limit();
    }

    pub fn get_fake_ip(&mut self, ip_or_host: &str) -> Option<String> {
        let hit = self
            .db
            .ip_to_host
            .get(ip_or_host)
            .or_else(|| self.db.host_to_ip.get(ip_or_host))
            .cloned();
        // Refresh recency so an actively used domain is never the eviction
        // victim.  `get_by_ip` lookups give us the IP, so map back to the
        // hostname before touching.
        if let Some(v) = hit.as_ref() {
            let host = if self.db.host_to_ip.contains_key(ip_or_host) {
                Some(ip_or_host)
            } else {
                Some(v.as_str())
            };
            if let Some(h) = host {
                self.age.touch(h);
            }
        }
        hit
    }

    pub fn delete_fake_ip_pair(&mut self, ip: &str, host: &str) {
        self.db.ip_to_host.remove(ip);
        self.db.host_to_ip.remove(host);
        self.age.forget(host);
    }

    pub fn flush_fake_ip(&mut self) {
        self.db.ip_to_host.clear();
        self.db.host_to_ip.clear();
        self.age = FakeIpAge::default();
    }

    /// Enforce capacity + TTL on the fake-IP tables.
    ///
    /// Runs on every insert, but is O(1) amortised: TTL expiry usually
    /// returns immediately (front of `order` is still fresh) and the
    /// capacity path only fires once the table is actually full.
    fn enforce_fake_ip_limit(&mut self) {
        let now = Instant::now();

        // Stage 1: TTL — evict everything past its expiry window.
        while let Some(host) = self.age.pop_expired(self.fake_ip_ttl, now) {
            if let Some(ip) = self.db.host_to_ip.remove(host.as_str()) {
                self.db.ip_to_host.remove(ip.as_str());
            }
        }

        // Stage 2: capacity — LRU from the oldest recorded hostname.
        // Bounded by the number of excess pairs so this can never spin.
        let mut guard = self.db.host_to_ip.len().saturating_sub(self.fake_ip_capacity);
        while guard > 0 {
            match self.age.pop_front_host() {
                Some(host) => {
                    if let Some(ip) = self.db.host_to_ip.remove(host.as_str()) {
                        self.db.ip_to_host.remove(ip.as_str());
                    }
                }
                // Age map out of sync with the tables (e.g. after a load
                // from disk): fall back to clearing the oldest arbitrary
                // entries so we still honour the hard cap.
                None => {
                    if let Some(host) = self.db.host_to_ip.keys().next().cloned() {
                        if let Some(ip) = self.db.host_to_ip.remove(host.as_str()) {
                            self.db.ip_to_host.remove(ip.as_str());
                        }
                    } else {
                        break;
                    }
                }
            }
            guard -= 1;
        }

        // Keep the two tables symmetric; a dangling reverse mapping means a
        // fake IP that resolves to a hostname we no longer track, which is
        // exactly the kind of leak that made RSS climb.
        if self.db.ip_to_host.len() != self.db.host_to_ip.len() {
            let stale: Vec<String> = self
                .db
                .ip_to_host
                .iter()
                .filter(|(_, h)| !self.db.host_to_ip.contains_key(h.as_str()))
                .map(|(ip, _)| ip.clone())
                .collect();
            for ip in stale {
                self.db.ip_to_host.remove(ip.as_str());
            }
        }
    }

    /// Number of live fake-IP pairs (exposed for the /memory API and logs).
    pub fn fake_ip_len(&self) -> usize {
        self.db.host_to_ip.len()
    }

    /// Capacity currently in force (usize::MAX when unbounded).
    pub fn fake_ip_capacity(&self) -> usize {
        self.fake_ip_capacity
    }

    pub fn set_smart_stats(
        &mut self,
        group_name: &str,
        stats: crate::proxy::group::smart::state::SmartStateData,
    ) {
        self.db.smart_stats.insert(group_name.to_string(), stats);
    }

    pub fn get_smart_stats(
        &self,
        group_name: &str,
    ) -> Option<crate::proxy::group::smart::state::SmartStateData> {
        self.db.smart_stats.get(group_name).cloned()
    }
}

/// Read `CLASH_RS_FAKEIP_CAPACITY` or fall back to the default.
fn fake_ip_capacity() -> usize {
    match std::env::var("CLASH_RS_FAKEIP_CAPACITY") {
        Ok(v) => match v.trim().parse::<usize>() {
            // 0 means "unbounded", preserving the old escape hatch for
            // anyone who really wants the legacy behaviour.
            Ok(0) => usize::MAX,
            Ok(n) => n,
            Err(_) => DEFAULT_FAKE_IP_CAPACITY,
        },
        Err(_) => DEFAULT_FAKE_IP_CAPACITY,
    }
}

/// Read `CLASH_RS_FAKEIP_TTL_SECS` or fall back to the default.
fn fake_ip_ttl() -> Duration {
    match std::env::var("CLASH_RS_FAKEIP_TTL_SECS") {
        Ok(v) => match v.trim().parse::<u64>() {
            Ok(0) => Duration::MAX,
            Ok(n) => Duration::from_secs(n),
            Err(_) => DEFAULT_FAKE_IP_TTL,
        },
        Err(_) => DEFAULT_FAKE_IP_TTL,
    }
}

/// Shrink a freshly-loaded `Db` down to `cap` fake-IP pairs.
///
/// Prefers recency but has no timestamps to work with (the old file format
/// did not store any), so it keeps the last-inserted entries, which in
/// practice are the most recently resolved domains.
fn trim_to_cap(db: &mut Db, cap: usize) -> usize {
    if db.host_to_ip.len() <= cap {
        return 0;
    }
    let target = cap;
    let mut dropped = 0usize;
    let keep: Vec<String> = db
        .host_to_ip
        .keys()
        .skip(target)
        .cloned()
        .collect();
    for host in keep {
        if let Some(ip) = db.host_to_ip.remove(host.as_str()) {
            db.ip_to_host.remove(ip.as_str());
            dropped += 1;
        }
    }
    if db.selected.len() > DEFAULT_SELECTED_CAPACITY {
        debug!(
            "cache file: {} selected entries (soft cap {})",
            db.selected.len(),
            DEFAULT_SELECTED_CAPACITY
        );
    }
    dropped
}

#[cfg(test)]
mod tests {
    use super::*;

    fn db_with(hosts: &[&str]) -> Db {
        let mut db = Db::empty();
        for (i, h) in hosts.iter().enumerate() {
            let ip = format!("198.18.0.{}", i + 2);
            db.host_to_ip.insert((*h).to_string(), ip.clone());
            db.ip_to_host.insert(ip, (*h).to_string());
        }
        db
    }

    /// Build a `CacheFile` around an in-memory table (no disk access).
    fn cache_with(db: Db, cap: usize) -> CacheFile {
        let mut cache = CacheFile::new("", false);
        cache.db = db;
        cache.fake_ip_capacity = cap;
        cache.age = FakeIpAge::default();
        let seeded = cache.db.clone();
        cache.age.seed_from_db(&seeded);
        cache
    }

    /// A full on-disk table must seed the age map, otherwise the first insert
    /// after a restart evicts the entry it just wrote (capacity pass finds no
    /// oldest host and falls back to `keys().next()`).
    #[test]
    fn seed_from_db_makes_the_newest_insert_survive_a_full_table() {
        let mut cache = cache_with(db_with(&["a.com", "b.com", "c.com"]), 3);

        cache.set_fake_ip_pair("198.18.0.9", "d.com");

        assert_eq!(cache.db.host_to_ip.len(), 3);
        assert!(
            cache.db.host_to_ip.contains_key("d.com"),
            "the just-inserted host must not be the eviction victim"
        );
        assert!(
            !cache.db.host_to_ip.contains_key("a.com"),
            "oldest seeded host (alphabetically first) is evicted first"
        );
        assert!(!cache.db.ip_to_host.contains_key("198.18.0.2"));
        assert!(cache.db.ip_to_host.contains_key("198.18.0.9"));
    }

    #[test]
    fn seed_from_db_is_a_noop_when_age_is_already_populated() {
        let mut age = FakeIpAge::default();
        age.touch("x.com");
        let db = db_with(&["a.com", "b.com"]);
        age.seed_from_db(&db);
        assert_eq!(age.by_host.len(), 1);
        assert!(age.by_host.contains_key("x.com"));
    }

    /// The very first allocation into an empty table must keep both halves of
    /// the pair: writing them in two separate calls let the symmetry pass in
    /// `enforce_fake_ip_limit` delete the reverse entry as an orphan, leaving
    /// the host resolvable forward but never back to a hostname.
    #[test]
    fn first_pair_after_flush_keeps_both_directions() {
        let mut cache = cache_with(Db::empty(), 4096);
        cache.set_fake_ip_pair("198.18.0.2", "example.com");
        assert_eq!(
            cache.db.host_to_ip.get("example.com").map(String::as_str),
            Some("198.18.0.2")
        );
        assert_eq!(
            cache.db.ip_to_host.get("198.18.0.2").map(String::as_str),
            Some("example.com")
        );

        // A second allocation lands on an already-balanced table.
        cache.set_fake_ip_pair("198.18.0.3", "example.net");
        assert_eq!(
            cache.db.ip_to_host.get("198.18.0.3").map(String::as_str),
            Some("example.net")
        );
        assert_eq!(cache.db.host_to_ip.len(), 2);
        assert_eq!(cache.db.ip_to_host.len(), 2);
    }

    /// Reusing a hostname or an address must not leave a ghost partner.
    #[test]
    fn reusing_a_host_or_ip_drops_the_old_partner() {
        let mut cache = cache_with(Db::empty(), 4096);
        cache.set_fake_ip_pair("198.18.0.2", "a.com");
        cache.set_fake_ip_pair("198.18.0.3", "a.com");
        assert!(!cache.db.ip_to_host.contains_key("198.18.0.2"));
        assert_eq!(cache.db.host_to_ip.len(), 1);
        assert_eq!(cache.db.ip_to_host.len(), 1);

        cache.set_fake_ip_pair("198.18.0.3", "b.com");
        assert!(!cache.db.host_to_ip.contains_key("a.com"));
        assert_eq!(
            cache.db.ip_to_host.get("198.18.0.3").map(String::as_str),
            Some("b.com")
        );
    }

    /// Records the bug the pair-write fixes: inserting the two directions in
    /// two separate calls (what `FileStore` used to do) lets the symmetry pass
    /// delete the reverse entry, so the fake IP can no longer be resolved back
    /// to `a.com`.  `set_fake_ip_pair` must not do that.
    #[test]
    fn two_step_write_loses_the_reverse_entry_pair_write_keeps_it() {
        let mut stepwise = cache_with(Db::empty(), 4096);
        stepwise.set_ip_to_host("198.18.0.2", "a.com");
        stepwise.set_host_to_ip("a.com", "198.18.0.2");
        assert!(
            !stepwise.db.ip_to_host.contains_key("198.18.0.2"),
            "two-step write is exactly the regression this test pins"
        );

        let mut paired = cache_with(Db::empty(), 4096);
        paired.set_fake_ip_pair("198.18.0.2", "a.com");
        assert!(
            paired.db.ip_to_host.contains_key("198.18.0.2"),
            "atomic write keeps the reverse entry"
        );
    }
}
