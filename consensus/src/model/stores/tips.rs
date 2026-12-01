use std::sync::Arc;

use itertools::Itertools;
use kaspa_consensus_core::BlockHashSet;
use kaspa_consensus_core::BlockHasher;
use kaspa_database::prelude::CachedDbSetItem;
use kaspa_database::prelude::DB;
use kaspa_database::prelude::DbWriter;
use kaspa_database::prelude::ReadLock;
use kaspa_database::prelude::StoreResult;
use kaspa_database::prelude::StoreResultExt;
use kaspa_database::prelude::{BatchDbWriter, DirectDbWriter};
use kaspa_database::registry::DatabaseStorePrefixes;
use kaspa_hashes::Hash;
use rocksdb::WriteBatch;

/// Reader API for `TipsStore`.
pub trait TipsStoreReader {
    fn get(&self) -> StoreResult<ReadLock<BlockHashSet>>;
}

pub trait TipsStore: TipsStoreReader {
    fn add_tip(&mut self, new_tip: Hash, new_tip_parents: &[Hash]) -> StoreResult<ReadLock<BlockHashSet>>;
    fn add_tip_batch(
        &mut self,
        batch: &mut WriteBatch,
        new_tip: Hash,
        new_tip_parents: &[Hash],
    ) -> StoreResult<ReadLock<BlockHashSet>> {
        self.add_tip_with_writer(BatchDbWriter::new(batch), new_tip, new_tip_parents)
    }
    fn add_tip_with_writer(
        &mut self,
        writer: impl DbWriter,
        new_tip: Hash,
        new_tip_parents: &[Hash],
    ) -> StoreResult<ReadLock<BlockHashSet>>;
    fn prune_tips_batch(&mut self, batch: &mut WriteBatch, pruned_tips: &[Hash]) -> StoreResult<()> {
        self.prune_tips_with_writer(BatchDbWriter::new(batch), pruned_tips)
    }
    fn prune_tips_with_writer(&mut self, writer: impl DbWriter, pruned_tips: &[Hash]) -> StoreResult<()>;
    fn delete_all_tips(&mut self, writer: &mut WriteBatch) -> StoreResult<()>;
}

/// A DB + cache implementation of `TipsStore` trait
#[derive(Clone)]
pub struct DbTipsStore {
    db: Arc<DB>,
    access: CachedDbSetItem<Hash, BlockHasher>,
}

impl DbTipsStore {
    pub fn new(db: Arc<DB>) -> Self {
        Self { db: Arc::clone(&db), access: CachedDbSetItem::new(db, DatabaseStorePrefixes::Tips.into()) }
    }

    pub fn clone_with_new_cache(&self) -> Self {
        Self::new(Arc::clone(&self.db))
    }

    /// Publish just the net tip changes for an ordered group of bodies in a single DB batch.
    pub(crate) fn add_tips_batch<'a>(
        &mut self,
        batch: &mut WriteBatch,
        blocks: impl IntoIterator<Item = (Hash, &'a [Hash])>,
    ) -> StoreResult<()> {
        let mut added = BlockHashSet::default();
        let mut removed = BlockHashSet::default();
        for (block, parents) in blocks {
            for parent in parents {
                added.remove(parent);
                removed.insert(*parent);
            }
            removed.remove(&block);
            added.insert(block);
        }
        self.access.update(BatchDbWriter::new(batch), &added.into_iter().collect_vec(), &removed.into_iter().collect_vec())?;
        Ok(())
    }

    pub fn is_initialized(&self) -> bool {
        self.access.read().optional().unwrap().is_some()
    }

    pub fn init_batch(&mut self, batch: &mut WriteBatch, initial_tips: &[Hash]) -> StoreResult<()> {
        self.access.update(BatchDbWriter::new(batch), initial_tips, &[])?;
        Ok(())
    }
}

impl TipsStoreReader for DbTipsStore {
    fn get(&self) -> StoreResult<ReadLock<BlockHashSet>> {
        self.access.read()
    }
}

impl TipsStore for DbTipsStore {
    fn add_tip(&mut self, new_tip: Hash, new_tip_parents: &[Hash]) -> StoreResult<ReadLock<BlockHashSet>> {
        self.access.update(DirectDbWriter::new(&self.db), &[new_tip], new_tip_parents)
    }

    fn add_tip_with_writer(
        &mut self,
        writer: impl DbWriter,
        new_tip: Hash,
        new_tip_parents: &[Hash],
    ) -> StoreResult<ReadLock<BlockHashSet>> {
        // New tip parents are no longer tips and hence removed
        self.access.update(writer, &[new_tip], new_tip_parents)
    }

    fn prune_tips_with_writer(&mut self, writer: impl DbWriter, pruned_tips: &[Hash]) -> StoreResult<()> {
        if pruned_tips.is_empty() {
            return Ok(());
        }
        self.access.update(writer, &[], pruned_tips)?;
        Ok(())
    }
    fn delete_all_tips(&mut self, writer: &mut WriteBatch) -> StoreResult<()> {
        let tips = self.get()?.read().iter().copied().collect_vec();
        self.access.update(BatchDbWriter::new(writer), &[], &tips)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kaspa_database::{create_temp_db, prelude::ConnBuilder};

    #[test]
    fn test_update_tips() {
        let (_lifetime, db) = create_temp_db!(ConnBuilder::default().with_files_limit(10));
        let mut store = DbTipsStore::new(db.clone());
        store.add_tip(1.into(), &[]).unwrap();
        store.add_tip(3.into(), &[]).unwrap();
        store.add_tip(5.into(), &[]).unwrap();
        let tips = store.add_tip(7.into(), &[3.into(), 5.into()]).unwrap();
        assert_eq!(tips.read().clone(), BlockHashSet::from_iter([1.into(), 7.into()]));
    }
}
