use kaspa_consensus_core::BlockHashSet;
use kaspa_database::{
    prelude::DB,
    registry::{DatabaseStorePrefixes as P, SEPARATOR},
};
use kaspa_hashes::{HASH_SIZE, Hash};

/// Rows that predate this uninterrupted stream of complete header batches. With a
/// sufficiently small existing database, enumerating these once is cheaper than
/// probing RocksDB for every new hash. A restarted, mature database takes the
/// normal lookup path after a bounded scan.
pub(super) struct InitialRows {
    hashes: BlockHashSet,
    pub(super) sequence: u64,
    seen: Box<[u64]>,
}

impl InitialRows {
    pub(super) fn read(db: &DB) -> Option<Self> {
        // A raw iterator takes one consistent view across all table ranges. Comparing
        // sequence numbers on either side includes writers racing its construction.
        let sequence = db.latest_sequence_number();
        let mut hashes = BlockHashSet::default();
        let mut remaining = 4096usize;
        let mut iter = db.raw_iterator();
        let stores: &[(&[u8], usize)] = &[
            (&[P::CompressedHeaders as u8], HASH_SIZE),
            (&[P::Headers as u8], HASH_SIZE),
            (&[P::Statuses as u8], HASH_SIZE),
            (&[P::Ghostdag as u8, 0], HASH_SIZE),
            (&[P::Reachability as u8, SEPARATOR], HASH_SIZE),
            (&[P::ReachabilityTreeChildren as u8, SEPARATOR], HASH_SIZE * 2),
            (&[P::ReachabilityFutureCoveringSet as u8, SEPARATOR], HASH_SIZE * 2),
        ];
        for &(prefix, expected_len) in stores {
            iter.seek(prefix);
            while let Some(key) = iter.key().and_then(|key| key.strip_prefix(prefix)) {
                remaining = remaining.checked_sub(1)?;
                if key.len() != expected_len {
                    return None;
                }
                // A set row starts with its owner. Its main reachability record
                // may have been deleted while this bucket survived.
                hashes.insert(Hash::from_slice(&key[..HASH_SIZE]));
                iter.next();
            }
            iter.status().ok()?;
        }
        (sequence == db.latest_sequence_number()).then(|| Self { sequence, hashes, seen: vec![0; 1 << 14].into_boxed_slice() })
    }

    pub(super) fn current(&self, db: &DB) -> bool {
        self.sequence == db.latest_sequence_number()
    }

    /// A set bit can represent any earlier receipt with the same prefix. Such a collision
    /// only restores the authoritative status lookup. A surviving row from before the scan
    /// or a write outside this header stream disables both absence hints.
    pub(super) fn receipt(&mut self, db: &DB, hash: Hash, published: u64) -> Option<(u64, bool)> {
        let bits = u32::from_le_bytes(hash.as_slice()[..4].try_into().unwrap()) as usize;
        let slot = (bits >> 6) & (self.seen.len() - 1);
        let mask = 1u64 << (bits & 63);
        let first = self.seen[slot] & mask == 0;
        self.seen[slot] |= mask;
        let sequence = db.latest_sequence_number();
        (self.sequence.checked_add(published) == Some(sequence) && !self.hashes.contains(&hash)).then_some((sequence, first))
    }

    /// A regular RocksDB batch consumes one sequence number per operation. Any
    /// additional write leaves an unaccounted gap, permanently disabling the view.
    pub(super) fn advance(&mut self, db: &DB, written: usize) {
        if let Some(sequence) = self.sequence.checked_add(written as u64)
            && sequence == db.latest_sequence_number()
        {
            self.sequence = sequence;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kaspa_database::{create_temp_db, prelude::ConnBuilder};
    use rocksdb::WriteBatch;

    #[test]
    fn snapshot_includes_legacy_headers_and_orphaned_reachability_buckets() {
        let (_life, db) = create_temp_db!(ConnBuilder::default().with_files_limit(10));
        let missing = Hash::from(9u64);
        for (i, prefix) in [
            vec![P::Headers as u8],
            vec![P::CompressedHeaders as u8],
            vec![P::Ghostdag as u8, 0],
            vec![P::Reachability as u8, SEPARATOR],
            vec![P::ReachabilityTreeChildren as u8, SEPARATOR],
            vec![P::ReachabilityFutureCoveringSet as u8, SEPARATOR],
        ]
        .into_iter()
        .enumerate()
        {
            let mut key = prefix;
            key.extend_from_slice(Hash::from(i as u64).as_slice());
            if i >= 4 {
                key.extend_from_slice(missing.as_slice());
            }
            db.put(key, []).unwrap();
        }
        let mut rows = InitialRows::read(&db).unwrap();
        for i in 0..6 {
            assert!(rows.receipt(&db, Hash::from(i as u64), 0).is_none());
        }
        assert!(rows.receipt(&db, missing, 0).is_some());
        let mut batch = WriteBatch::default();
        batch.put(b"own row", []);
        batch.put(b"second own row", []);
        let count = batch.len();
        db.write(batch).unwrap();
        rows.advance(&db, count);
        assert!(rows.receipt(&db, missing, 0).is_some());
        db.put(b"untracked", []).unwrap();
        db.put(b"own row", []).unwrap();
        rows.advance(&db, 1);
        assert!(rows.receipt(&db, missing, 0).is_none());
    }

    #[test]
    fn status_hint_covers_previous_rows_receipts_and_unrelated_writers() {
        let (_life, db) = create_temp_db!(ConnBuilder::default().with_files_limit(10));
        let existing = Hash::from_bytes([11; 32]);
        let mut key = vec![P::Statuses as u8];
        key.extend_from_slice(existing.as_slice());
        db.put(key, [0]).unwrap();
        let mut rows = InitialRows::read(&db).unwrap();
        let seq = rows.sequence;
        assert!(rows.receipt(&db, existing, 0).is_none());
        let fresh = Hash::from_bytes([42; 32]);
        assert_eq!(rows.receipt(&db, fresh, 0), Some((seq, true)));
        assert_eq!(rows.receipt(&db, fresh, 0), Some((seq, false)));
        let collision = Hash::from_bytes({
            let mut b = fresh.as_bytes();
            b[31] ^= 1;
            b
        });
        db.put(b"publisher", []).unwrap();
        assert_eq!(rows.receipt(&db, collision, 1), Some((seq + 1, false)));
        db.put(b"other writer", []).unwrap();
        assert_eq!(rows.receipt(&db, Hash::from_bytes([27; 32]), 1), None);
    }

    #[test]
    fn snapshot_declines_unknown_key_shapes_and_large_databases() {
        let (_life, db) = create_temp_db!(ConnBuilder::default().with_files_limit(10));
        let bad = [P::CompressedHeaders as u8, 1];
        db.put(bad, []).unwrap();
        assert!(InitialRows::read(&db).is_none());
        db.delete(bad).unwrap();
        let mut batch = WriteBatch::default();
        for i in 0..4097u64 {
            let mut key = vec![P::CompressedHeaders as u8];
            key.extend_from_slice(Hash::from(i).as_slice());
            batch.put(key, []);
        }
        db.write(batch).unwrap();
        assert!(InitialRows::read(&db).is_none());
    }
}
