use parking_lot::Mutex;
use std::{
    collections::hash_map::RandomState,
    hash::{BuildHasher, Hash},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

// A keyed hash selects one bucket. Within it, full key equality determines a hit.
const BUCKET_SIZE: usize = 4;

struct Bucket<K, V> {
    entries: [Option<(K, V)>; BUCKET_SIZE],
    next: usize,
}

impl<K, V> Default for Bucket<K, V> {
    fn default() -> Self {
        Self { entries: std::array::from_fn(|_| None), next: 0 }
    }
}

struct CacheStorage<K, V, S> {
    buckets: Box<[Mutex<Bucket<K, V>>]>,
    size: usize,
    hasher: S,
}

impl<K: Hash, V, S: BuildHasher> CacheStorage<K, V, S> {
    fn index(&self, key: &K) -> usize {
        self.hasher.hash_one(key) as usize % self.buckets.len()
    }
}

#[derive(Clone)]
pub struct Cache<TKey: Clone + Hash + Eq + Send + Sync, TData: Clone + Send + Sync, S = RandomState> {
    storage: Arc<CacheStorage<TKey, TData, S>>,
    counters: Arc<TxScriptCacheCounters>,
}

impl<TKey: Clone + Hash + Eq + Send + Sync, TData: Clone + Send + Sync, S: BuildHasher + Default> Cache<TKey, TData, S> {
    pub fn new(size: u64) -> Self {
        Self::with_counters(size, Default::default())
    }

    pub fn with_counters(size: u64, counters: Arc<TxScriptCacheCounters>) -> Self {
        let size = size as usize;
        let buckets = (0..size.div_ceil(BUCKET_SIZE)).map(|_| Mutex::new(Bucket::default())).collect();
        Self { storage: Arc::new(CacheStorage { buckets, size, hasher: S::default() }), counters }
    }

    pub fn clear(&self) {
        // Acquire every bucket in the same order so a concurrent clear, lookup or insert
        // observes an atomic clear of the cache.
        let mut guards = self.storage.buckets.iter().map(Mutex::lock).collect::<Vec<_>>();
        for bucket in &mut guards {
            **bucket = Bucket::default();
        }
    }

    pub(crate) fn get(&self, key: &TKey) -> Option<TData> {
        if self.storage.size == 0 {
            return None;
        }
        let index = self.storage.index(key);
        let bucket = self.storage.buckets[index].lock();
        let (_, value) = bucket.entries.iter().flatten().find(|(stored, _)| stored == key)?;
        let value = value.clone();
        drop(bucket);
        self.counters.get_counts.fetch_add(1, Ordering::Relaxed);
        Some(value)
    }

    pub(crate) fn insert(&self, key: TKey, data: TData) {
        if self.storage.size == 0 {
            return;
        }
        let index = self.storage.index(&key);
        let mut bucket = self.storage.buckets[index].lock();
        if let Some((_, value)) = bucket.entries.iter_mut().flatten().find(|(stored, _)| stored == &key) {
            *value = data;
        } else {
            // Replace the oldest entry in this bucket, preserving recently warmed signatures.
            let next = bucket.next;
            bucket.entries[next] = Some((key, data));
            let capacity = (self.storage.size - index * BUCKET_SIZE).min(BUCKET_SIZE);
            bucket.next = if next + 1 == capacity { 0 } else { next + 1 };
        }
        drop(bucket);
        self.counters.insert_counts.fetch_add(1, Ordering::Relaxed);
    }
}

#[derive(Default)]
pub struct TxScriptCacheCounters {
    pub insert_counts: AtomicU64,
    pub get_counts: AtomicU64,
}

impl TxScriptCacheCounters {
    pub fn snapshot(&self) -> TxScriptCacheCountersSnapshot {
        TxScriptCacheCountersSnapshot {
            insert_counts: self.insert_counts.load(Ordering::Relaxed),
            get_counts: self.get_counts.load(Ordering::Relaxed),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct TxScriptCacheCountersSnapshot {
    pub insert_counts: u64,
    pub get_counts: u64,
}

impl TxScriptCacheCountersSnapshot {
    pub fn hit_ratio(&self) -> f64 {
        if self.insert_counts > 0 { self.get_counts as f64 / self.insert_counts as f64 } else { 0f64 }
    }
}

impl core::ops::Sub for &TxScriptCacheCountersSnapshot {
    type Output = TxScriptCacheCountersSnapshot;

    fn sub(self, rhs: Self) -> Self::Output {
        Self::Output {
            insert_counts: self.insert_counts.saturating_sub(rhs.insert_counts),
            get_counts: self.get_counts.saturating_sub(rhs.get_counts),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::hash::{BuildHasherDefault, Hasher};

    // Map all keys to the final, partially filled bucket when the cache size is six.
    #[derive(Default)]
    struct ConstantHasher;
    impl Hasher for ConstantHasher {
        fn finish(&self) -> u64 {
            1
        }
        fn write(&mut self, _: &[u8]) {}
    }
    type CollidingCache = Cache<u32, bool, BuildHasherDefault<ConstantHasher>>;

    #[test]
    fn cache_collisions_and_capacity() {
        let cache = CollidingCache::new(6);
        cache.insert(1, false);
        cache.insert(2, true);
        cache.insert(2, false);
        assert_eq!(cache.get(&1), Some(false));
        assert_eq!(cache.get(&2), Some(false));
        assert_eq!(cache.get(&3), None);
        cache.insert(3, true);
        assert_eq!(cache.get(&1), None);
        assert_eq!(cache.get(&2), Some(false));
        assert_eq!(cache.get(&3), Some(true));
        let other = cache.clone();
        other.clear();
        assert_eq!(cache.get(&3), None);
        let disabled = CollidingCache::new(0);
        disabled.insert(1, true);
        assert_eq!(disabled.get(&1), None);
    }
}
