use std::sync::Arc;

use kaspa_consensus_core::BlockHasher;
use kaspa_database::prelude::CachePolicy;
use kaspa_database::prelude::DB;
use kaspa_database::prelude::StoreError;
use kaspa_database::prelude::{BatchDbWriter, CachedDbAccess, DirectDbWriter, StoreResultExt};
use kaspa_database::registry::DatabaseStorePrefixes;
use kaspa_hashes::Hash;
use parking_lot::{Mutex, MutexGuard};
use rocksdb::WriteBatch;

pub trait PruningSamplesStoreReader {
    fn pruning_sample_from_pov(&self, hash: Hash) -> Result<Hash, StoreError>;
}

pub trait PruningSamplesStore: PruningSamplesStoreReader {
    // This is append only
    fn insert(&self, hash: Hash, pruning_sample_from_pov: Hash) -> Result<(), StoreError>;
    fn delete(&self, hash: Hash) -> Result<(), StoreError>;
}

/// A DB + cache implementation of `PruningSamplesStore` trait, with concurrency support.
#[derive(Clone)]
pub struct DbPruningSamplesStore {
    db: Arc<DB>,
    access: CachedDbAccess<Hash, Hash, BlockHasher>,
    insertions: Arc<Mutex<()>>,
}

impl DbPruningSamplesStore {
    pub fn new(db: Arc<DB>, cache_policy: CachePolicy) -> Self {
        Self {
            db: Arc::clone(&db),
            access: CachedDbAccess::new(db, cache_policy, DatabaseStorePrefixes::PruningSamples.into()),
            insertions: Default::default(),
        }
    }

    pub fn clone_with_new_cache(&self, cache_policy: CachePolicy) -> Self {
        Self {
            db: self.db.clone(),
            access: CachedDbAccess::new(self.db.clone(), cache_policy, DatabaseStorePrefixes::PruningSamples.into()),
            insertions: self.insertions.clone(),
        }
    }

    /// Protects selected-parent sample observations until the corresponding chain group
    /// has published its rows. Proof imports and path validation may also insert samples.
    pub(crate) fn stage_insertions(&self) -> PruningSampleWriter<'_> {
        PruningSampleWriter { store: self, _guard: self.insertions.lock() }
    }

    pub fn insert_batch(&self, batch: &mut WriteBatch, hash: Hash, pruning_sample_from_pov: Hash) -> Result<(), StoreError> {
        let _guard = self.insertions.lock();
        if self.access.has(hash)? {
            return Err(StoreError::HashAlreadyExists(hash));
        }
        self.access.write(BatchDbWriter::new(batch), hash, pruning_sample_from_pov)?;
        Ok(())
    }

    pub fn delete_batch(&self, batch: &mut WriteBatch, hash: Hash) -> Result<(), StoreError> {
        self.access.delete(BatchDbWriter::new(batch), hash)
    }
}

pub(crate) struct StagedPruningSample {
    pub value: Hash,
    new: bool,
}

pub(crate) struct PruningSampleWriter<'a> {
    store: &'a DbPruningSamplesStore,
    _guard: MutexGuard<'a, ()>,
}

impl PruningSampleWriter<'_> {
    pub fn stage(&self, hash: Hash, sample: Hash) -> Result<StagedPruningSample, StoreError> {
        let existing = self.store.pruning_sample_from_pov(hash).optional()?;
        Ok(StagedPruningSample { value: existing.unwrap_or(sample), new: existing.is_none() })
    }

    pub fn write_batch(&self, batch: &mut WriteBatch, hash: Hash, sample: StagedPruningSample) -> Result<(), StoreError> {
        if sample.new {
            self.store.access.write(BatchDbWriter::new(batch), hash, sample.value)?;
        }
        Ok(())
    }
}

impl PruningSamplesStoreReader for DbPruningSamplesStore {
    fn pruning_sample_from_pov(&self, hash: Hash) -> Result<Hash, StoreError> {
        self.access.read(hash)
    }
}

impl PruningSamplesStore for DbPruningSamplesStore {
    fn insert(&self, hash: Hash, pruning_sample_from_pov: Hash) -> Result<(), StoreError> {
        let _guard = self.insertions.lock();
        if self.access.has(hash)? {
            return Err(StoreError::HashAlreadyExists(hash));
        }
        self.access.write(DirectDbWriter::new(&self.db), hash, pruning_sample_from_pov)?;
        Ok(())
    }

    fn delete(&self, hash: Hash) -> Result<(), StoreError> {
        self.access.delete(DirectDbWriter::new(&self.db), hash)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kaspa_database::{create_temp_db, prelude::ConnBuilder};

    #[test]
    fn staged_sample_and_direct_import_choose_the_same_winner_for_descendants() {
        let (_lifetime, db) = create_temp_db!(ConnBuilder::default().with_files_limit(10));
        let store = DbPruningSamplesStore::new(db.clone(), CachePolicy::Empty);
        let imported = store.clone_with_new_cache(CachePolicy::Empty);
        let hash = Hash::from_u64_word(1);
        let staged_value = Hash::from_u64_word(2);
        let proof_value = Hash::from_u64_word(3);

        let writer = store.stage_insertions();
        let sample = writer.stage(hash, staged_value).unwrap();
        assert_eq!(sample.value, staged_value);
        std::thread::scope(|scope| {
            let (started, wait) = std::sync::mpsc::sync_channel(0);
            let imported = &imported;
            let importer = scope.spawn(move || {
                assert!(imported.insertions.try_lock().is_none());
                started.send(()).unwrap();
                imported.insert(hash, proof_value)
            });
            wait.recv().unwrap();
            let mut batch = WriteBatch::default();
            writer.write_batch(&mut batch, hash, sample).unwrap();
            db.write(batch).unwrap();
            drop(writer);
            assert!(matches!(importer.join().unwrap(),Err(StoreError::HashAlreadyExists(h)) if h==hash));
        });
        assert_eq!(imported.pruning_sample_from_pov(hash).unwrap(), staged_value);

        let imported_first = Hash::from_u64_word(4);
        imported.insert(imported_first, proof_value).unwrap();
        let writer = store.stage_insertions();
        let sample = writer.stage(imported_first, staged_value).unwrap();
        assert_eq!(sample.value, proof_value);
        let mut batch = WriteBatch::default();
        writer.write_batch(&mut batch, imported_first, sample).unwrap();
        assert!(batch.is_empty());
    }
}
