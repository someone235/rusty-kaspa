use crate::model::services::reachability::ReachabilityService;
use crate::{
    consensus::{
        services::{
            ConsensusServices, DbBlockDepthManager, DbDagTraversalManager, DbGhostdagManager, DbParentsManager, DbPruningPointManager,
            DbWindowManager,
        },
        storage::ConsensusStorage,
    },
    errors::{BlockProcessResult, RuleError},
    model::{
        services::reachability::MTReachabilityService,
        stores::{
            DB,
            block_window_cache::{BlockWindowCacheStore, BlockWindowCacheWriter, BlockWindowHeap},
            daa::DbDaaStore,
            depth::DbDepthStore,
            ghostdag::{DbGhostdagStore, GhostdagData, GhostdagStoreReader},
            header_staging::{self, HeaderWrites, StagedHeader},
            headers::{DbHeadersStore, HeaderWithBlockLevel},
            headers_selected_tip::{DbHeadersSelectedTipStore, HeadersSelectedTipStoreReader},
            pruning::{DbPruningStore, PruningStoreReader},
            reachability::{DbReachabilityStore, StagingReachabilityStore},
            relations::{DbRelationsStore, RelationsStoreReader},
            statuses::{DbStatusesStore, StatusesStore, StatusesStoreBatchExtensions, StatusesStoreReader},
        },
    },
    params::Params,
    pipeline::deps_manager::{BlockProcessingMessage, BlockResultSender, BlockTask, BlockTaskDependencyManager, TaskId},
    processes::{ghostdag::ordering::SortableBlock, reachability::inquirer as reachability, relations::RelationsStoreExtensions},
};
use crossbeam_channel::{Receiver, Sender};
use itertools::Itertools;
use kaspa_consensus_core::{
    BlockHashMap, BlockHashSet, BlockLevel,
    blockhash::{BlockHashes, ORIGIN},
    blockstatus::BlockStatus::{self, StatusHeaderOnly, StatusInvalid},
    config::genesis::GenesisBlock,
    header::Header,
};
use kaspa_consensusmanager::{SessionLock, SessionReadGuard};
use kaspa_database::prelude::{BatchDbWriter, StoreResultExt, StoreResultUnitExt};
use kaspa_hashes::Hash;
use kaspa_utils::vec::VecExtensions;
use parking_lot::{RwLock, RwLockReadGuard};
use rayon::ThreadPool;
use rocksdb::{WriteBatch, WriteBatchIterator};
use std::ops::Range;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

use super::super::{MAX_INLINE_BLOCKS, ProcessingCounters};
use super::{HeaderPow, initial_rows::InitialRows};

#[derive(Clone)]
pub struct HeaderProcessingContext {
    pub hash: Hash,
    pub header: Arc<Header>,
    pub pruning_point: Hash,
    pub block_level: BlockLevel,
    pub known_direct_parents: BlockHashes,

    absent_at: Option<u64>,

    // Staging data
    pub ghostdag_data: Option<Arc<GhostdagData>>,
    pub block_window_for_difficulty: Option<Arc<BlockWindowHeap>>,
    pub block_window_for_past_median_time: Option<Arc<BlockWindowHeap>>,
    pub mergeset_non_daa: Option<BlockHashSet>,
    pub merge_depth_root: Option<Hash>,
    pub finality_point: Option<Hash>,
}

impl HeaderProcessingContext {
    pub fn new(
        hash: Hash,
        header: Arc<Header>,
        block_level: BlockLevel,
        pruning_point: Hash,
        known_direct_parents: BlockHashes,
    ) -> Self {
        Self {
            hash,
            header,
            block_level,
            pruning_point,
            known_direct_parents,
            absent_at: None,
            ghostdag_data: None,
            block_window_for_difficulty: None,
            mergeset_non_daa: None,
            block_window_for_past_median_time: None,
            merge_depth_root: None,
            finality_point: None,
        }
    }

    /// Returns the primary (level 0) GHOSTDAG data of this header.
    /// NOTE: expected to be called only after GHOSTDAG computation was pushed into the context
    pub fn ghostdag_data(&self) -> &Arc<GhostdagData> {
        self.ghostdag_data.as_ref().unwrap()
    }
}

/// The most recent 128 topologically ordered headers are tracked. The transitive past of each new
/// block, restricted to blocks newly inserted in this batch, fits in one word. All other
/// known parents predate the batch and therefore cannot contain any of its new blocks in their past.
#[derive(Default)]
struct HeaderBatchContext {
    sibling: Option<HeaderProcessingContext>,
    absent: Option<(Hash, u64)>,
    status_absent_at: Option<u64>,
    ancestry: BlockHashMap<(u128, u128)>,
}

impl HeaderBatchContext {
    fn record_receipt(&mut self, db: &DB, hash: Hash, initial: Option<&mut InitialRows>, published: u64) {
        let hint = initial.and_then(|rows| rows.receipt(db, hash, published));
        self.absent = hint.map(|(sequence, _)| (hash, sequence));
        self.status_absent_at = hint.and_then(|(sequence, first)| first.then_some(sequence));
    }

    fn absence_sequence(&self, hash: Hash) -> Option<u64> {
        self.absent.filter(|&(candidate, _)| candidate == hash).map(|(_, sequence)| sequence)
    }

    fn insert(&mut self, hash: Hash, parents: &[Hash]) {
        if self.ancestry.len() == u128::BITS as usize {
            self.ancestry.clear();
        }
        let bit = 1u128 << self.ancestry.len();
        let past = parents.iter().filter_map(|p| self.ancestry.get(p)).fold(bit, |bits, &(_, past)| bits | past);
        self.ancestry.insert(hash, (bit, past));
    }

    fn is_ancestor(&self, ancestor: Hash, descendant: Hash) -> Option<bool> {
        Some(self.ancestry.get(&ancestor)?.0 & self.ancestry.get(&descendant)?.1 != 0)
    }
}

/// Put neighboring keys next to one another before RocksDB inserts them into its memtable.
/// Reorder complete encoded records, preserving their bytes and the order of all equal keys.
fn order_header_writes(batch: WriteBatch) -> WriteBatch {
    // The last two bytes of the sort key carry the original position.
    if batch.len() > usize::from(u16::MAX) + 1 {
        return batch;
    }
    struct Entries<'a> {
        bytes: &'a [u8],
        end: usize,
        spans: Vec<Range<usize>>,
        order: Vec<u64>,
        supported: bool,
    }
    impl Entries<'_> {
        fn record(&mut self, tag: u8, key: &[u8], tail: &[u8]) {
            // Plain default-CF deletion (0) and put (1) records end with the last
            // slice returned by RocksDB's own iterator. Decline any other encoding.
            let start = self.end;
            let base = self.bytes.as_ptr().addr();
            let Some(key_start) = key.as_ptr().addr().checked_sub(base) else {
                self.supported = false;
                return;
            };
            let Some(end) = tail.as_ptr().addr().checked_sub(base).and_then(|s| s.checked_add(tail.len())) else {
                self.supported = false;
                return;
            };
            if self.bytes.get(start) != Some(&tag) || key_start <= start || key_start > end || end > self.bytes.len() {
                self.supported = false;
                return;
            }
            // Only the prefix has to be in order for insertion locality. An exact
            // key (and any shorter prefix that compares equal here) keeps input order.
            let mut sort_key = [0; 8];
            let n = key.len().min(6);
            sort_key[..n].copy_from_slice(&key[..n]);
            sort_key[6..].copy_from_slice(&(self.spans.len() as u16).to_be_bytes());
            self.order.push(u64::from_be_bytes(sort_key));
            self.spans.push(start..end);
            self.end = end;
        }
    }
    impl WriteBatchIterator for Entries<'_> {
        fn put(&mut self, key: &[u8], value: &[u8]) {
            self.record(1, key, value);
        }
        fn delete(&mut self, key: &[u8]) {
            self.record(0, key, key);
        }
    }

    let bytes = batch.data();
    let preamble = WriteBatch::default().data().len();
    let mut entries = Entries {
        bytes,
        end: preamble,
        spans: Vec::with_capacity(batch.len()),
        order: Vec::with_capacity(batch.len()),
        supported: true,
    };
    batch.iterate(&mut entries);
    if !entries.supported || entries.end != bytes.len() || entries.spans.len() != batch.len() {
        return batch;
    }
    entries.order.sort_unstable();
    let mut ordered = Vec::with_capacity(bytes.len());
    ordered.extend_from_slice(&bytes[..preamble]);
    for id in entries.order {
        ordered.extend_from_slice(&bytes[entries.spans[usize::from(id as u16)].clone()]);
    }
    WriteBatch::from_data(&ordered)
}

/// RocksDB WriteBatch records follow a fixed64 sequence and fixed32 count. The two
/// producers own disjoint store prefixes and preserve all within-store ordering.
fn combine_header_writes(headers: WriteBatch, links: WriteBatch) -> WriteBatch {
    let mut data = Vec::with_capacity(headers.data().len() + links.data().len());
    data.extend_from_slice(WriteBatch::default().data());
    assert_eq!(data.len(), 12);
    let count = u32::try_from(headers.len() + links.len()).unwrap();
    data[8..].copy_from_slice(&count.to_le_bytes());
    data.extend_from_slice(&headers.data()[12..]);
    data.extend_from_slice(&links.data()[12..]);
    WriteBatch::from_data(&data)
}

type PreparedHeader = (BlockTask, BlockResultSender, BlockResultSender, Option<HeaderPow>);

pub struct HeaderProcessor {
    pub(super) validation: HeaderValidator,
    stream_validation: HeaderValidator,
    // Channels
    receiver: Receiver<BlockProcessingMessage>,
    body_sender: Sender<BlockProcessingMessage>,

    // Thread pool
    pub(super) thread_pool: Arc<ThreadPool>,

    // Pruning lock
    pruning_lock: SessionLock,
    proof_import_lock: Arc<RwLock<()>>,

    // Dependency manager
    task_manager: BlockTaskDependencyManager<Option<HeaderPow>>,
}

impl std::ops::Deref for HeaderProcessor {
    type Target = HeaderValidator;
    fn deref(&self) -> &Self::Target {
        &self.validation
    }
}

/// Store handles and consensus rules used to validate one header.
#[derive(Clone)]
pub struct HeaderValidator {
    // Config
    pub(super) genesis: GenesisBlock,
    pub(super) timestamp_deviation_tolerance: u64,
    pub(super) max_block_parents: u8,
    pub(super) mergeset_size_limit: u64,
    pub(super) skip_proof_of_work: bool,
    pub(super) max_block_level: BlockLevel,
    pub(super) block_version: u16,

    // DB
    db: Arc<DB>,

    // Stores
    pub(super) relations_store: Arc<RwLock<DbRelationsStore>>,
    pub(super) reachability_store: Arc<RwLock<DbReachabilityStore>>,
    pub(super) reachability_relations_store: Arc<RwLock<DbRelationsStore>>,
    pub(super) ghostdag_store: Arc<DbGhostdagStore>,
    pub(super) statuses_store: Arc<RwLock<DbStatusesStore>>,
    pub(super) pruning_point_store: Arc<RwLock<DbPruningStore>>,
    pub(super) block_window_cache_for_difficulty: Arc<BlockWindowCacheStore>,
    pub(super) block_window_cache_for_past_median_time: Arc<BlockWindowCacheStore>,
    pub(super) daa_excluded_store: Arc<DbDaaStore>,
    pub(super) headers_store: Arc<DbHeadersStore>,
    pub(super) headers_selected_tip_store: Arc<RwLock<DbHeadersSelectedTipStore>>,
    pub(super) depth_store: Arc<DbDepthStore>,

    // Managers and services
    pub(super) ghostdag_manager: DbGhostdagManager,
    pub(super) _dag_traversal_manager: DbDagTraversalManager,
    pub(super) window_manager: DbWindowManager,
    pub(super) depth_manager: DbBlockDepthManager,
    pub(super) reachability_service: MTReachabilityService<DbReachabilityStore>,
    pub(super) _pruning_point_manager: DbPruningPointManager,
    pub(super) parents_manager: DbParentsManager,

    // Counters
    counters: Arc<ProcessingCounters>,
}

impl HeaderProcessor {
    pub fn new(
        receiver: Receiver<BlockProcessingMessage>,
        body_sender: Sender<BlockProcessingMessage>,
        thread_pool: Arc<ThreadPool>,
        params: &Params,
        db: Arc<DB>,
        storage: &Arc<ConsensusStorage>,
        services: &Arc<ConsensusServices>,
        pruning_lock: SessionLock,
        counters: Arc<ProcessingCounters>,
    ) -> Self {
        let validation = HeaderValidator {
            genesis: params.genesis.clone(),
            db,

            relations_store: storage.relations_store.clone(),
            reachability_store: storage.reachability_store.clone(),
            reachability_relations_store: storage.reachability_relations_store.clone(),
            ghostdag_store: storage.ghostdag_store.clone(),
            statuses_store: storage.statuses_store.clone(),
            pruning_point_store: storage.pruning_point_store.clone(),
            daa_excluded_store: storage.daa_excluded_store.clone(),
            headers_store: storage.headers_store.clone(),
            depth_store: storage.depth_store.clone(),
            headers_selected_tip_store: storage.headers_selected_tip_store.clone(),
            block_window_cache_for_difficulty: storage.block_window_cache_for_difficulty.clone(),
            block_window_cache_for_past_median_time: storage.block_window_cache_for_past_median_time.clone(),

            ghostdag_manager: services.ghostdag_manager.clone(),
            _dag_traversal_manager: services.dag_traversal_manager.clone(),
            window_manager: services.window_manager.clone(),
            reachability_service: services.reachability_service.clone(),
            depth_manager: services.depth_manager.clone(),
            _pruning_point_manager: services.pruning_point_manager.clone(),
            parents_manager: services.parents_manager.clone(),

            counters,

            timestamp_deviation_tolerance: params.timestamp_deviation_tolerance,
            max_block_parents: params.max_block_parents(),
            mergeset_size_limit: params.mergeset_size_limit(),
            skip_proof_of_work: params.skip_proof_of_work,
            max_block_level: params.max_block_level,
            block_version: params.block_version(),
        };
        // A bulk publisher holds the public store guards across all three stages. The receiver
        // reads the same caches through these handles and overlays its pending changes. The
        // private handles are only used inside the guarded scope of publish_while_validating.
        let mut reader = validation.clone();
        reader.reachability_store = Arc::new(RwLock::new(storage.reachability_store.read().clone()));
        reader.relations_store = Arc::new(RwLock::new(storage.relations_store.read().clone()));
        reader.pruning_point_store = Arc::new(RwLock::new(storage.pruning_point_store.read().clone()));
        reader.statuses_store = Arc::new(RwLock::new(storage.statuses_store.read().clone()));
        reader.headers_selected_tip_store = Arc::new(RwLock::new(storage.headers_selected_tip_store.read().clone()));
        let relations = crate::model::services::relations::MTRelationsService::new(reader.relations_store.clone());
        let reach = MTReachabilityService::new(reader.reachability_store.clone());
        reader.reachability_service = reach.clone();
        reader.ghostdag_manager = DbGhostdagManager::new(
            params.genesis.hash,
            params.ghostdag_k(),
            storage.ghostdag_store.clone(),
            relations.clone(),
            storage.headers_store.clone(),
            reach.clone(),
        );
        reader.depth_manager = DbBlockDepthManager::new(
            params.merge_depth(),
            params.finality_depth(),
            params.genesis.hash,
            storage.depth_store.clone(),
            reach.clone(),
            storage.ghostdag_store.clone(),
            storage.headers_store.clone(),
        );
        reader.parents_manager =
            DbParentsManager::new(params.max_block_level, params.genesis.hash, storage.headers_store.clone(), reach, relations);
        Self {
            validation,
            stream_validation: reader,
            receiver,
            body_sender,
            thread_pool,
            pruning_lock,
            proof_import_lock: services.pruning_proof_manager.header_import_lock.clone(),
            task_manager: BlockTaskDependencyManager::new(),
        }
    }

    pub fn worker(self: &Arc<HeaderProcessor>) {
        let mut initial_rows = None;
        'receive: while let Ok(msg) = self.receiver.recv() {
            if matches!(&msg, BlockProcessingMessage::Process(t, ..) if t.is_ordinary() && t.block().is_header_only())
                && self.receiver.len() >= 16
            {
                let batch: Vec<_> = std::iter::once(msg).chain(self.receiver.try_iter().take(2047)).collect();
                // The usual IBD stream arrives in topological order. Keep its context and commit
                // work on one thread while the pool prepares independent PoW checks.
                if Self::is_ordered_header_batch(&batch) {
                    self.task_manager.wait_for_idle();
                    let initial = initial_rows.get_or_insert_with(|| InitialRows::read(&self.db));
                    self.process_header_batch(batch, initial.as_mut());
                } else {
                    for msg in batch {
                        let BlockProcessingMessage::Process(task, block_result, virtual_result) = msg else { break 'receive };
                        self.queue_message(task, block_result, virtual_result);
                    }
                }
            } else {
                let BlockProcessingMessage::Process(task, block_result, virtual_result) = msg else { break };
                self.queue_message(task, block_result, virtual_result);
            }
        }

        // Wait until all workers are idle before exiting
        self.task_manager.wait_for_idle();

        // Pass the exit signal on to the following processor
        self.body_sender.send(BlockProcessingMessage::Exit).unwrap();
    }

    fn is_ordered_header_batch(batch: &[BlockProcessingMessage]) -> bool {
        let mut later = BlockHashSet::default();
        batch.iter().rev().all(|msg| {
            let BlockProcessingMessage::Process(task, ..) = msg else { return false };
            let block = task.block();
            task.is_ordinary()
                && block.is_header_only()
                && block.header.direct_parents().iter().all(|p| !later.contains(p))
                && later.insert(block.hash())
        })
    }

    fn process_header_batch(self: &Arc<Self>, batch: Vec<BlockProcessingMessage>, mut initial: Option<&mut InitialRows>) {
        // Initialize the optional device while validating the preceding header stream.
        #[cfg(feature = "cuda-schnorr")]
        kaspa_txscript::start_schnorr_accelerator();

        let can_skip_prefetch = initial.as_deref().is_some_and(|rows| rows.current(&self.db));
        let streaming = can_skip_prefetch && batch.len() >= 192;
        if streaming {
            // A pool task can be waiting for a pruning writer. Each job may instead be claimed
            // by the receiver. A worker that already claimed the job uses only immutable header
            // data, so it can always finish without any of the guarded stores.
            let mut jobs = Vec::new();
            let groups = batch.into_iter().chunks(8);
            for group in &groups {
                let pending = Arc::new(parking_lot::Mutex::new(Some(group.collect::<Vec<_>>())));
                let for_worker = pending.clone();
                let (sender, done) = crossbeam_channel::bounded(1);
                let processor = self.clone();
                self.thread_pool.spawn_fifo(move || {
                    let group = for_worker.lock().take();
                    if let Some(group) = group {
                        let _ = sender.send(processor.prepare_independent_headers(group));
                    }
                });
                jobs.push((pending, done));
            }
            for part in &jobs.into_iter().chunks(128) {
                let messages = part.flat_map(|(pending, done)| {
                    if let Ok(prepared) = done.try_recv() {
                        prepared
                    } else {
                        let claimed = pending.lock().take();
                        if let Some(group) = claimed { self.prepare_independent_headers(group) } else { done.recv().unwrap() }
                    }
                });
                self.publish_while_validating(messages, initial.as_deref_mut().unwrap());
            }
            return;
        }
        let groups = batch.into_iter().chunks(8);
        let mut prepared = Vec::new();
        for group in &groups {
            let messages: Vec<_> = group.collect();
            let (sender, receiver) = crossbeam_channel::bounded(1);
            let processor = self.clone();
            self.thread_pool.spawn_fifo(move || {
                let mut to_prefetch = smallvec::SmallVec::<[Hash; 8]>::new();
                let group: Vec<_> = messages
                    .into_iter()
                    .map(|msg| {
                        let BlockProcessingMessage::Process(task, block_result, virtual_result) = msg else { unreachable!() };
                        let pow = processor.prepare_header_pow(&task.block().header);
                        if !can_skip_prefetch && pow.as_ref().is_some_and(|pow| pow.meets_target || processor.skip_proof_of_work) {
                            to_prefetch.push(task.block().hash());
                        }
                        (task, block_result, virtual_result, pow)
                    })
                    .collect();
                to_prefetch.sort_unstable();
                if !to_prefetch.is_empty() {
                    processor.reachability_store.read().prefetch_empty_sets(&to_prefetch);
                }
                let _ = sender.send(group);
            });
            prepared.push(receiver);
        }

        let mut prune_guard = None;
        let mut batch_context = HeaderBatchContext::default();
        let mut pending = Vec::new();
        let mut responses = Vec::new();
        for group in prepared {
            let messages = match group.try_recv() {
                Ok(messages) => messages,
                Err(crossbeam_channel::TryRecvError::Empty) => {
                    // A queued pool task may itself be waiting for a pruning writer. Release
                    // the read lock before waiting for PoW, and discard state tied to that lock.
                    self.flush_headers(&mut pending, &mut responses, initial.as_deref_mut());
                    drop(prune_guard.take());
                    batch_context = HeaderBatchContext::default();
                    group.recv().unwrap()
                }
                Err(crossbeam_channel::TryRecvError::Disconnected) => panic!("header preparation worker exited"),
            };
            if prune_guard.is_none() {
                prune_guard = Some(self.lock_header_view());
                self.start_header_view();
            }
            for (task, block_result, virtual_result, pow) in messages {
                let hash = task.block().hash();
                batch_context.record_receipt(&self.db, hash, initial.as_deref_mut(), 0);
                let res = self.process_locked_header(&task, pow, Some((&mut batch_context, &mut pending)));
                responses.push((block_result, virtual_result, res));
            }
            // Overlap the next window of PoW jobs with the current durable write,
            // while bounding the size of every protected staging view and response set.
            if responses.len() >= 512 {
                self.flush_headers(&mut pending, &mut responses, initial.as_deref_mut());
                drop(prune_guard.take());
                batch_context = HeaderBatchContext::default();
            }
        }
        self.flush_headers(&mut pending, &mut responses, initial.as_deref_mut());
    }

    fn prepare_independent_headers(&self, group: Vec<BlockProcessingMessage>) -> Vec<PreparedHeader> {
        group
            .into_iter()
            .map(|msg| {
                let BlockProcessingMessage::Process(task, block_result, virtual_result) = msg else { unreachable!() };
                let header = &task.block().header;
                let pow = self.check_header_structure_and_time(header).ok().map(|_| self.calculate_pow(header));
                (task, block_result, virtual_result, pow)
            })
            .collect()
    }

    // Initial sync can overlap validation, encoding, and the ordered RocksDB writer. The public
    // mutable store guards span the whole window. The validator reads preceding groups through
    // the staging view even if their cache entries are evicted before reaching RocksDB.
    fn publish_while_validating(&self, messages: impl Iterator<Item = PreparedHeader>, initial: &mut InitialRows) {
        let _session = self.lock_header_view();
        let _pruning_point = self.pruning_point_store.read();
        let reader = &self.stream_validation;
        let mut batch_context = HeaderBatchContext::default();
        let mut pending = Vec::new();
        let mut responses = Vec::new();
        let mut parent_count = 0;
        let mut accepted = 0;
        let published = AtomicU64::new(0);
        std::thread::scope(|scope| {
            let (ready, started) = crossbeam_channel::bounded(0);
            let (output, input) = crossbeam_channel::bounded::<(Vec<HeaderProcessingContext>, Arc<HeaderWrites>)>(1);
            let published = &published;
            let base_sequence = initial.sequence;
            scope.spawn(move || self.publish_header_stream(ready, input, published, base_sequence));
            started.recv().unwrap();
            reader.start_header_view();
            let mut send_part = |pending: &mut Vec<HeaderProcessingContext>| {
                let writes = header_staging::detach();
                if !pending.is_empty() || !writes.invalid.is_empty() {
                    accepted += pending.len();
                    parent_count += pending.iter().map(|ctx| ctx.header.direct_parents().len() as u64).sum::<u64>();
                    output.send((std::mem::take(pending), writes)).unwrap();
                }
            };
            for (task, block_result, virtual_result, pow) in messages {
                let hash = task.block().hash();
                batch_context.record_receipt(&self.db, hash, Some(initial), published.load(Ordering::Acquire));
                let result = reader.process_locked_header(&task, pow, Some((&mut batch_context, &mut pending)));
                responses.push((block_result, virtual_result, result));
                if responses.len() % 160 == 0 {
                    send_part(&mut pending);
                }
            }
            send_part(&mut pending);
            drop(header_staging::finish());
        });
        initial.advance(&self.db, published.load(Ordering::Acquire) as usize);
        self.counters.dep_counts.fetch_add(parent_count, Ordering::Relaxed);
        self.counters.header_counts.fetch_add(accepted as u64, Ordering::Relaxed);
        for (block, virt, result) in responses {
            let _ = block.send(result.clone());
            let _ = virt.send(result);
        }
    }

    // Acquire the same store locks in the same order as the individual commit path. Wait for
    // the disk worker before releasing them. Each group is independently recoverable and all
    // result senders remain with the receiver until the last group has committed.
    fn publish_header_stream(
        &self,
        ready: Sender<()>,
        input: Receiver<(Vec<HeaderProcessingContext>, Arc<HeaderWrites>)>,
        published: &AtomicU64,
        base_sequence: u64,
    ) {
        let reach = self.reachability_store.upgradable_read();
        let mut hst = self.headers_selected_tip_store.write();
        let mut tip = hst.get().unwrap();
        let mut relations = self.relations_store.write();
        let mut reach_relations = self.reachability_relations_store.write();
        let mut statuses = self.statuses_store.write();
        let mut reach = parking_lot::RwLockUpgradableReadGuard::upgrade(reach);
        std::thread::scope(|publish| {
            let (disk, link_rows) = crossbeam_channel::bounded::<WriteBatch>(1);
            let (append, headers) = crossbeam_channel::bounded::<Vec<HeaderProcessingContext>>(1);
            let (encoded, header_rows) = crossbeam_channel::bounded::<WriteBatch>(1);
            publish.spawn(move || {
                for mut group in headers {
                    let mut batch = WriteBatch::with_capacity_bytes(768 * group.len());
                    self.append_header_rows(&mut group, true, &mut batch, Some((published, base_sequence)));
                    encoded.send(order_header_writes(batch)).unwrap();
                }
            });
            publish.spawn(move || {
                let mut options = rocksdb::WriteOptions::default();
                options.set_memtable_insert_hint_per_batch(true);
                for links in link_rows {
                    let batch = combine_header_writes(header_rows.recv().unwrap(), links);
                    let count = batch.len();
                    self.db.write_opt(batch, &options).unwrap();
                    published.fetch_add(count as u64, Ordering::Release);
                }
            });
            ready.send(()).unwrap();
            for (contexts, writes) in input {
                let parents = contexts.iter().map(|ctx| (ctx.hash, ctx.known_direct_parents.clone())).collect::<Vec<_>>();
                let mut batch = WriteBatch::with_capacity_bytes(768 * contexts.len());
                append.send(contexts).unwrap();
                if let Some(next_tip) = &writes.selected_tip
                    && *next_tip != tip
                {
                    tip = next_tip.clone();
                    hst.set_batch(&mut batch, tip.clone()).unwrap();
                }
                HeaderValidator::write_header_links(
                    &mut batch,
                    parents.iter().map(|(hash, parents)| (*hash, parents)),
                    &writes.invalid,
                    true,
                    &mut relations,
                    &mut reach_relations,
                    &mut statuses,
                );
                StagingReachabilityStore::commit_changes(&mut reach, &writes.reachability, &mut batch).unwrap();
                disk.send(order_header_writes(batch)).unwrap();
            }
        });
    }

    fn flush_headers(
        &self,
        contexts: &mut Vec<HeaderProcessingContext>,
        responses: &mut Vec<(BlockResultSender, BlockResultSender, BlockProcessResult<BlockStatus>)>,
        initial: Option<&mut InitialRows>,
    ) {
        let staged = header_staging::finish();
        if !contexts.is_empty() || staged.as_ref().is_some_and(|w| !w.invalid.is_empty()) {
            let written = self.commit_headers(contexts, staged);
            if let Some(rows) = initial {
                rows.advance(&self.db, written);
            }
            let parents = contexts.iter().map(|ctx| ctx.header.direct_parents().len() as u64).sum();
            self.counters.dep_counts.fetch_add(parents, Ordering::Relaxed);
            self.counters.header_counts.fetch_add(contexts.len() as u64, Ordering::Relaxed);
            contexts.clear();
        }
        for (block_result, virtual_result, res) in responses.drain(..) {
            let _ = block_result.send(res.clone());
            let _ = virtual_result.send(res);
        }
    }

    fn queue_message(
        self: &Arc<Self>,
        task: BlockTask,
        block_result_transmitter: super::super::deps_manager::BlockResultSender,
        virtual_state_result_transmitter: super::super::deps_manager::BlockResultSender,
    ) {
        // During headers-first sync the body stream often arrives after the entire header
        // queue drained. Forward these bodies in receiver order, so the body task manager
        // registers every pending parent before its children.
        if !task.block().is_header_only() && self.task_manager.is_idle() {
            let _prune_guard = self.pruning_lock.blocking_read();
            if self.statuses_store.read().cached_status(task.block().hash()) == Some(StatusHeaderOnly) {
                self.body_sender
                    .send(BlockProcessingMessage::Process(task, block_result_transmitter, virtual_state_result_transmitter))
                    .unwrap();
                return;
            }
        }

        let header = (task.is_ordinary() && task.block().is_header_only()).then(|| task.block().header.clone());
        if let Some(task_id) =
            self.task_manager.register(task, block_result_transmitter, virtual_state_result_transmitter, header.is_some())
        {
            let processor = self.clone();
            self.thread_pool.spawn(move || {
                // PoW depends only on the header. Prepare it concurrently for a stream
                // of headers whose contextual validation must wait for their parents.
                let pow = header.and_then(|header| processor.prepare_header_pow(&header));
                processor.queue_block(task_id, pow);
            });
        }
    }

    fn prepare_header_pow(&self, header: &Header) -> Option<HeaderPow> {
        if self.statuses_store.read().get(header.hash).optional().unwrap().is_some()
            || self.check_header_structure_and_time(header).is_err()
        {
            return None;
        }
        Some(self.calculate_pow(header))
    }

    fn queue_block(self: &Arc<HeaderProcessor>, mut task_id: TaskId, mut pow: Option<HeaderPow>) {
        for _ in 0..MAX_INLINE_BLOCKS {
            let Some((task, prepared)) = self.task_manager.try_begin(task_id, pow) else { return };
            let res = self.process_header(&task, prepared);

            let dependent_tasks = self.task_manager.end(
                task,
                |task,
                 block_result_transmitter: tokio::sync::oneshot::Sender<Result<BlockStatus, RuleError>>,
                 virtual_state_result_transmitter| {
                    if res.is_err() || task.block().is_header_only() {
                        // We don't care if receivers were dropped
                        let _ = block_result_transmitter.send(res.clone());
                        let _ = virtual_state_result_transmitter.send(res.clone());
                    } else {
                        self.body_sender
                            .send(BlockProcessingMessage::Process(task, block_result_transmitter, virtual_state_result_transmitter))
                            .unwrap();
                    }
                },
            );

            let mut ready = dependent_tasks.into_iter();
            let Some(next) = ready.next() else { return };
            for (dep, pow) in ready {
                let processor = self.clone();
                self.thread_pool.spawn(move || processor.queue_block(dep, pow));
            }
            (task_id, pow) = next;
        }
        let processor = self.clone();
        self.thread_pool.spawn_fifo(move || processor.queue_block(task_id, pow));
    }

    /// Callers may already hold a consensus-session read guard when they import a
    /// proof. Acquire the pruning session first. The import side never reacquires it.
    fn lock_header_view(&self) -> (RwLockReadGuard<'_, ()>, SessionReadGuard<'_>) {
        let prune_guard = self.pruning_lock.blocking_read();
        let import_guard = self.proof_import_lock.read();
        (import_guard, prune_guard)
    }

    fn process_header(&self, task: &BlockTask, pow: Option<HeaderPow>) -> BlockProcessResult<BlockStatus> {
        let _guards = self.lock_header_view();
        self.process_locked_header(task, pow, None)
    }
}

impl HeaderValidator {
    fn start_header_view(&self) {
        let stores = [
            Arc::as_ptr(&self.headers_store).addr(),
            Arc::as_ptr(&self.ghostdag_store).addr(),
            Arc::as_ptr(&self.daa_excluded_store).addr(),
            Arc::as_ptr(&self.depth_store).addr(),
            self.relations_store.data_ptr().addr(),
            self.statuses_store.data_ptr().addr(),
            self.reachability_store.data_ptr().addr(),
        ];
        header_staging::start(
            stores,
            Arc::as_ptr(&self.block_window_cache_for_difficulty).addr(),
            Arc::as_ptr(&self.block_window_cache_for_past_median_time).addr(),
        );
    }

    fn process_locked_header(
        &self,
        task: &BlockTask,
        pow: Option<HeaderPow>,
        mut batch: Option<(&mut HeaderBatchContext, &mut Vec<HeaderProcessingContext>)>,
    ) -> BlockProcessResult<BlockStatus> {
        let header = &task.block().header;
        let statuses = self.statuses_store.read();
        let absent = batch
            .as_ref()
            .and_then(|(ctx, _)| ctx.status_absent_at)
            .is_some_and(|sequence| sequence == self.db.latest_sequence_number());
        let status_option = if absent { None } else { statuses.get(header.hash).optional().unwrap() };
        drop(statuses);

        match status_option {
            Some(StatusInvalid) => return Err(RuleError::KnownInvalid),
            Some(status) => return Ok(status),
            None => {}
        }

        self.check_header_structure_and_time(header)?;
        let HeaderPow { block_level, meets_target } = pow.unwrap_or_else(|| self.calculate_pow(header));
        if !meets_target && !self.skip_proof_of_work {
            return Err(RuleError::InvalidPoW);
        }

        // Validate the header depending on task type
        match task {
            BlockTask::Ordinary { .. } => {
                let absent_at = batch.as_ref().and_then(|(b, _)| b.absence_sequence(header.hash));
                let reused = batch.as_ref().and_then(|(b, _)| b.sibling.as_ref()).filter(|ctx| {
                    let previous = &ctx.header;
                    previous.parents_by_level == header.parents_by_level
                        && previous.blue_score == header.blue_score
                        && previous.blue_work == header.blue_work
                        && previous.daa_score == header.daa_score
                        && previous.bits == header.bits
                        && previous.timestamp <= header.timestamp
                        && ctx.pruning_point == self.pruning_point_store.read().pruning_point().unwrap()
                        && (absent_at.is_some_and(|seq| seq == self.db.latest_sequence_number())
                            || !self.ghostdag_store.has(header.hash).unwrap())
                });
                let ctx = if let Some(ctx) = reused {
                    // Every contextual field is derived from these same parents. A later
                    // timestamp passes the same lower bound. Recheck status since a concurrent
                    // body validation can invalidate a parent.
                    self.check_parents_exist(header)?;
                    self.counters.mergeset_counts.fetch_add(ctx.ghostdag_data().mergeset_size() as u64, Ordering::Relaxed);
                    HeaderProcessingContext { hash: header.hash, header: header.clone(), block_level, absent_at, ..ctx.clone() }
                } else {
                    let ctx = self.validate_header(header, block_level, batch.as_ref().map(|(b, _)| &**b))?;
                    if let Some((batch, _)) = batch.as_mut() {
                        batch.sibling = Some(ctx.clone());
                    }
                    ctx
                };
                if let Some((batch, pending)) = batch {
                    batch.insert(ctx.hash, &ctx.known_direct_parents);
                    self.stage_header(&ctx);
                    pending.push(ctx);
                    return Ok(StatusHeaderOnly);
                }
                self.commit_headers(&mut [ctx], None);
            }
            BlockTask::Trusted { .. } => {
                let ctx = self.validate_trusted_header(header, block_level)?;
                self.commit_trusted_header(ctx, header);
            }
        }

        // Report counters
        self.counters.header_counts.fetch_add(1, Ordering::Relaxed);
        self.counters.dep_counts.fetch_add(header.direct_parents().len() as u64, Ordering::Relaxed);

        Ok(StatusHeaderOnly)
    }

    /// Runs contextual validation after the header passes isolation checks
    fn validate_header(
        &self,
        header: &Arc<Header>,
        block_level: BlockLevel,
        batch: Option<&HeaderBatchContext>,
    ) -> BlockProcessResult<HeaderProcessingContext> {
        self.check_parents_exist(header)?;
        if let Some(batch) = batch
            && header.direct_parents().iter().all(|p| batch.ancestry.contains_key(p))
        {
            for &a in header.direct_parents() {
                for &b in header.direct_parents() {
                    if a != b && batch.is_ancestor(a, b) == Some(true) {
                        return Err(RuleError::InvalidParentsRelation(a, b));
                    }
                }
            }
        } else {
            self.check_parents_incest(header)?;
        }
        let mut ctx = self.build_processing_context(header, block_level);
        ctx.absent_at = batch.and_then(|b| b.absence_sequence(header.hash));
        self.ghostdag(&mut ctx, batch);
        self.pre_pow_validation(&mut ctx, header)?;

        if let Err(e) = self.post_pow_validation(&mut ctx, header) {
            if !header_staging::invalidate(ctx.hash) {
                self.statuses_store.write().set(ctx.hash, StatusInvalid).unwrap();
            }
            return Err(e);
        }

        Ok(ctx)
    }

    // Trusted headers only need GHOSTDAG computation after isolation checks.
    fn validate_trusted_header(&self, header: &Arc<Header>, block_level: BlockLevel) -> BlockProcessResult<HeaderProcessingContext> {
        let mut ctx = self.build_processing_context(header, block_level);
        self.ghostdag(&mut ctx, None);
        Ok(ctx)
    }

    fn build_processing_context(&self, header: &Arc<Header>, block_level: u8) -> HeaderProcessingContext {
        HeaderProcessingContext::new(
            header.hash,
            header.clone(),
            block_level,
            self.pruning_point_store.read().pruning_point().unwrap(),
            self.collect_known_direct_parents(header),
        )
    }

    fn collect_known_direct_parents(&self, header: &Header) -> BlockHashes {
        let relations_read = self.relations_store.read();
        Arc::new(
            header
                .direct_parents()
                .iter()
                .copied()
                // filter out parents not part of the kept contiguous Dag - which is represented by the stored relations 
                .filter(|&parent| relations_read.has(parent).unwrap())
                .collect_vec()
                // This kicks-in only for trusted blocks. If an ordinary block is 
                // missing direct parents it will fail validation.
                .push_if_empty(ORIGIN),
        )
    }

    /// Runs the GHOSTDAG algorithm and writes the data into the context (if hasn't run already)
    fn ghostdag(&self, ctx: &mut HeaderProcessingContext, batch: Option<&HeaderBatchContext>) {
        let stored = if ctx.absent_at.is_some_and(|seq| seq == self.db.latest_sequence_number()) {
            None
        } else {
            self.ghostdag_store.get_data(ctx.hash).optional().unwrap()
        };
        let ghostdag_data = stored.unwrap_or_else(|| {
            if let Some(batch) = batch {
                Arc::new(self.ghostdag_manager.ghostdag_with_ancestry(&ctx.known_direct_parents, &|a, b| {
                    batch.is_ancestor(a, b).unwrap_or_else(|| self.reachability_service.is_dag_ancestor_of(a, b))
                }))
            } else {
                Arc::new(self.ghostdag_manager.ghostdag(&ctx.known_direct_parents))
            }
        });
        self.counters.mergeset_counts.fetch_add(ghostdag_data.mergeset_size() as u64, Ordering::Relaxed);
        ctx.ghostdag_data = Some(ghostdag_data);
    }

    fn stage_header(&self, ctx: &HeaderProcessingContext) {
        header_staging::update_reachability(|changes, previous_tip| {
            let mut store = StagingReachabilityStore::with_changes(self.reachability_store.upgradable_read(), changes);
            // A direct store writer can change the database between validation
            // and acquisition of this guard. Recheck before populating either set.
            if ctx.absent_at.is_some_and(|seq| seq == self.db.latest_sequence_number()) {
                store.expect_fresh(ctx.hash);
            }
            let mut tip = previous_tip.unwrap_or_else(|| self.headers_selected_tip_store.read().get().unwrap());
            Self::stage_reachability(ctx, &mut store, &mut tip);
            (store.into_changes(), Some(tip))
        });
        let mut parents = ctx.known_direct_parents.clone();
        if parents.iter().enumerate().any(|(i, parent)| parents[..i].contains(parent)) {
            parents = Arc::new(parents.iter().copied().unique().collect());
        }
        header_staging::insert(
            ctx.hash,
            StagedHeader {
                header: HeaderWithBlockLevel { header: ctx.header.clone(), block_level: ctx.block_level },
                ghostdag: ctx.ghostdag_data().clone(),
                parents,
                non_daa: Arc::new(ctx.mergeset_non_daa.as_ref().unwrap().clone()),
                depth: ctx.merge_depth_root.unwrap(),
                finality: ctx.finality_point.unwrap(),
                difficulty_window: ctx.block_window_for_difficulty.clone(),
                median_window: ctx.block_window_for_past_median_time.clone(),
            },
        );
    }

    fn stage_reachability(ctx: &HeaderProcessingContext, staging: &mut StagingReachabilityStore<'_>, tip: &mut SortableBlock) {
        let gd = ctx.ghostdag_data();
        reachability::add_block(staging, ctx.hash, gd.selected_parent, &mut gd.unordered_mergeset_without_selected_parent()).unwrap();
        let candidate = SortableBlock::new(ctx.hash, ctx.header.blue_work);
        if candidate > *tip && reachability::is_chain_ancestor_of(staging, ctx.pruning_point, ctx.hash).unwrap() {
            reachability::hint_virtual_selected_parent(staging, ctx.hash).unwrap();
            *tip = candidate;
        }
    }

    fn append_header_rows(
        &self,
        contexts: &mut [HeaderProcessingContext],
        ordered: bool,
        batch: &mut WriteBatch,
        stream: Option<(&AtomicU64, u64)>,
    ) {
        // Publish append-only data first. Each hash is unique in this group.
        for ctx in contexts {
            // insert_batch checks both the current and legacy header tables. An ordinary
            // block with no status and no stored header has no derived rows: ordinary
            // writes are atomic and proof import always stores the header before its rows.
            if ctx.absent_at.is_some_and(|sequence| {
                let expected = stream.map_or(Some(sequence), |(published, base)| base.checked_add(published.load(Ordering::Acquire)));
                expected == Some(self.db.latest_sequence_number())
            }) {
                self.headers_store.write_batch(batch, ctx.hash, ctx.header.clone(), ctx.block_level).unwrap();
            } else {
                self.headers_store.insert_batch(batch, ctx.hash, ctx.header.clone(), ctx.block_level).unwrap();
            }
            let gd = ctx.ghostdag_data.as_ref().unwrap();
            let non_daa = Arc::new(ctx.mergeset_non_daa.take().unwrap());
            let depth = ctx.merge_depth_root.unwrap();
            let finality = ctx.finality_point.unwrap();
            if ordered && ctx.hash != ORIGIN {
                self.ghostdag_store.update_batch(batch, ctx.hash, gd).unwrap();
                self.daa_excluded_store.set_batch(batch, ctx.hash, non_daa).unwrap();
                self.depth_store.set_batch(batch, ctx.hash, depth, finality).unwrap();
            } else {
                self.ghostdag_store.insert_batch(batch, ctx.hash, gd).unwrap();
                self.daa_excluded_store.insert_batch(batch, ctx.hash, non_daa).unwrap();
                self.depth_store.insert_batch(batch, ctx.hash, depth, finality).unwrap();
            }
            if let Some(window) = ctx.block_window_for_difficulty.take() {
                self.block_window_cache_for_difficulty.insert(ctx.hash, window);
            }
            if let Some(window) = ctx.block_window_for_past_median_time.take() {
                self.block_window_cache_for_past_median_time.insert(ctx.hash, window);
            }
        }
    }

    fn write_header_links<'a>(
        batch: &mut WriteBatch,
        parents: impl Iterator<Item = (Hash, &'a BlockHashes)>,
        invalid: &BlockHashSet,
        ordered: bool,
        relations: &mut DbRelationsStore,
        reachability_relations: &mut DbRelationsStore,
        statuses: &mut DbStatusesStore,
    ) {
        for (hash, parents) in parents {
            for store in [&mut *relations, &mut *reachability_relations] {
                if ordered && hash != ORIGIN {
                    store.insert_fresh_with_writer(BatchDbWriter::new(batch), hash, parents.clone()).unwrap();
                } else {
                    store.insert_batch(batch, hash, parents.clone()).unwrap();
                }
            }
            statuses.set_batch(batch, hash, StatusHeaderOnly).unwrap();
        }
        for &hash in invalid {
            statuses.set_batch(batch, hash, StatusInvalid).unwrap();
        }
    }

    fn commit_headers(&self, contexts: &mut [HeaderProcessingContext], staged: Option<HeaderWrites>) -> usize {
        let ordered = staged.is_some();
        let mut batch = WriteBatch::with_capacity_bytes(1024 * contexts.len());

        self.append_header_rows(contexts, ordered, &mut batch, None);

        let HeaderWrites { reachability, selected_tip, invalid } = staged.unwrap_or_default();
        let mut staging = StagingReachabilityStore::with_changes(self.reachability_store.upgradable_read(), reachability);
        let mut hst_write = self.headers_selected_tip_store.write();
        let old_tip = hst_write.get().unwrap();
        let mut tip = selected_tip.unwrap_or_else(|| old_tip.clone());
        if !ordered {
            for ctx in &*contexts {
                Self::stage_reachability(ctx, &mut staging, &mut tip);
            }
        }
        if tip != old_tip {
            hst_write.set_batch(&mut batch, tip).unwrap();
        }

        let mut relations_write = self.relations_store.write();
        let mut reachability_relations_write = self.reachability_relations_store.write();
        let mut statuses_write = self.statuses_store.write();
        Self::write_header_links(
            &mut batch,
            contexts.iter().map(|ctx| (ctx.hash, &ctx.known_direct_parents)),
            &invalid,
            ordered,
            &mut relations_write,
            &mut reachability_relations_write,
            &mut statuses_write,
        );
        let reachability_write = staging.commit(&mut batch).unwrap();
        let written = batch.len();
        if ordered {
            let mut options = rocksdb::WriteOptions::default();
            options.set_memtable_insert_hint_per_batch(true);
            self.db.write_opt(order_header_writes(batch), &options).unwrap();
        } else {
            self.db.write(batch).unwrap();
        }

        drop(reachability_write);
        drop(statuses_write);
        drop(reachability_relations_write);
        drop(relations_write);
        drop(hst_write);
        written
    }

    fn commit_trusted_header(&self, ctx: HeaderProcessingContext, _header: &Header) {
        let ghostdag_data = ctx.ghostdag_data.as_ref().unwrap();

        // Create a DB batch writer
        let mut batch = WriteBatch::default();

        // This data might have been already written when applying the pruning proof.
        self.ghostdag_store.insert_batch(&mut batch, ctx.hash, ghostdag_data).idempotent().unwrap();

        let mut relations_write = self.relations_store.write();
        relations_write.insert_batch(&mut batch, ctx.hash, ctx.known_direct_parents).idempotent().unwrap();

        let statuses_write = self.statuses_store.set_batch(&mut batch, ctx.hash, StatusHeaderOnly).unwrap();

        // Flush the batch to the DB
        self.db.write(batch).unwrap();

        // Calling the drops explicitly after the batch is written in order to avoid possible errors.
        drop(statuses_write);
        drop(relations_write);
    }
}

impl HeaderProcessor {
    pub fn process_genesis(&self) {
        // Init headers selected tip and selected chain stores
        let mut batch = WriteBatch::default();
        let mut hst_write = self.headers_selected_tip_store.write();
        hst_write.set_batch(&mut batch, SortableBlock::new(self.genesis.hash, 0.into())).unwrap();
        self.db.write(batch).unwrap();
        drop(hst_write);

        // Write the genesis header
        let mut genesis_header: Header = (&self.genesis).into();
        // Force the provided genesis hash. Important for some tests which manually modify the genesis hash.
        // Note that for official nets (mainnet, testnet etc) they are guaranteed to be equal as enforced by a test in genesis.rs
        genesis_header.hash = self.genesis.hash;
        let genesis_header = Arc::new(genesis_header);

        let mut ctx = HeaderProcessingContext::new(
            self.genesis.hash,
            genesis_header.clone(),
            self.max_block_level,
            self.genesis.hash,
            BlockHashes::new(vec![ORIGIN]),
        );
        ctx.ghostdag_data = Some(Arc::new(self.ghostdag_manager.genesis_ghostdag_data()));
        ctx.mergeset_non_daa = Some(Default::default());
        ctx.merge_depth_root = Some(ORIGIN);
        ctx.finality_point = Some(ORIGIN);

        self.commit_headers(&mut [ctx], None);
    }

    pub fn init(&self) {
        if self.relations_store.read().has(ORIGIN).unwrap() {
            return;
        }

        let mut batch = WriteBatch::default();
        let mut relations_write = self.relations_store.write();
        relations_write.insert_batch(&mut batch, ORIGIN, BlockHashes::new(vec![])).unwrap();
        self.ghostdag_store.insert_batch(&mut batch, ORIGIN, &self.ghostdag_manager.origin_ghostdag_data()).unwrap();
        let mut hst_write = self.headers_selected_tip_store.write();
        hst_write.set_batch(&mut batch, SortableBlock::new(ORIGIN, 0.into())).unwrap();
        self.db.write(batch).unwrap();
        drop(hst_write);
        drop(relations_write);
    }
}

#[cfg(test)]
mod tests {
    use super::HeaderBatchContext;
    use kaspa_hashes::Hash;

    #[test]
    fn batch_ancestry_distinguishes_siblings_and_includes_merged_pasts() {
        let mut batch = HeaderBatchContext::default();
        let hashes = [1u64, 2, 3, 4, 5].map(Hash::from);
        let [outside, a, b, c, d] = hashes;
        batch.insert(a, &[outside]);
        batch.insert(b, &[outside]);
        batch.insert(c, &[a]);
        batch.insert(d, &[b, c]);
        assert_eq!(batch.is_ancestor(a, b), Some(false));
        assert_eq!(batch.is_ancestor(b, a), Some(false));
        assert_eq!(batch.is_ancestor(a, d), Some(true));
        assert_eq!(batch.is_ancestor(b, d), Some(true));
        assert_eq!(batch.is_ancestor(c, c), Some(true));
        assert_eq!(batch.is_ancestor(outside, d), None);
        assert_eq!(batch.is_ancestor(d, outside), None);
    }

    #[test]
    fn combined_header_tables_match_an_atomic_write_batch() {
        use rocksdb::WriteBatch;
        let mut headers = WriteBatch::default();
        let mut links = WriteBatch::default();
        let mut expected = WriteBatch::default();
        for batch in [&mut headers, &mut expected] {
            batch.put(b"header", vec![37; 150]);
            batch.put(b"header", b"latest");
        }
        for batch in [&mut links, &mut expected] {
            batch.put(b"relation", b"");
            batch.delete(b"relation");
        }
        let actual = super::combine_header_writes(headers, links);
        assert_eq!(actual.data(), expected.data());
        assert_eq!(super::combine_header_writes(WriteBatch::default(), actual).data(), expected.data());
    }

    #[test]
    fn sorted_headers_preserve_encoded_writes_and_same_key_order() {
        use kaspa_database::prelude::ConnBuilder;
        use rocksdb::WriteBatch;

        let (_life, db) = kaspa_database::create_temp_db!(ConnBuilder::default().with_files_limit(10));
        let mut batch = WriteBatch::default();
        batch.put(b"zzzzzz2", b"drop");
        batch.put(b"zzzzzz1", b"long-value".repeat(400));
        batch.put(b"zzz", b"");
        batch.delete(b"zzzzzz1");
        batch.put(b"zzzzzz1", b"last");
        batch.put(b"", b"last");
        batch.delete(b"zzzzzz2");
        let original = batch.data().to_owned();
        let ordered = super::order_header_writes(batch);
        assert_ne!(ordered.data(), original);
        db.write(ordered).unwrap();
        assert_eq!(db.get(b"zzzzzz2").unwrap(), None);
        assert_eq!(db.get(b"zzzzzz1").unwrap().as_deref(), Some(&b"last"[..]));
        assert_eq!(db.get(b"zzz").unwrap().as_deref(), Some(&b""[..]));
        assert_eq!(db.get(b"").unwrap().as_deref(), Some(&b"last"[..]));

        let mut other = WriteBatch::default();
        other.put_log_data(b"log");
        other.put(b"a", b"1");
        let bytes = other.data().to_owned();
        assert_eq!(super::order_header_writes(other).data(), bytes);
    }

    #[test]
    fn proof_import_waits_for_headers_with_a_session_reader_and_pruning_writer() {
        use crate::{config::ConfigBuilder, consensus::test_consensus::TestConsensus, params::SIMNET_PARAMS};
        use kaspa_consensus_core::{api::ConsensusApi, errors::pruning::PruningImportError, header::Header};
        use std::{
            sync::{Arc, mpsc},
            thread,
            time::Duration,
        };

        let config = ConfigBuilder::new(SIMNET_PARAMS).build();
        let tc = TestConsensus::new(&config);
        let consensus = tc.consensus_clone();
        let session = consensus.session_lock();
        let headers = consensus.header_processor.lock_header_view();
        let header = Arc::new(Header::from(&config.genesis));
        let (ready_tx, ready_rx) = mpsc::channel();
        let (enter_tx, enter_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        let importing_consensus = consensus.clone();
        let import = thread::spawn(move || {
            let _session = session.blocking_read();
            ready_tx.send(()).unwrap();
            enter_rx.recv().unwrap();
            // This error is returned immediately after acquiring the import lock.
            let result = importing_consensus.import_pruning_points(vec![header.clone(), header]);
            done_tx.send(matches!(result, Err(PruningImportError::DuplicatedPastPruningPoints(1)))).unwrap();
        });
        ready_rx.recv().unwrap();
        let session = consensus.session_lock();
        let (writer_tx, writer_rx) = mpsc::channel();
        let pruning = thread::spawn(move || {
            writer_tx.send(()).unwrap();
            let _writer = session.blocking_write();
        });
        writer_rx.recv().unwrap();
        enter_tx.send(()).unwrap();
        assert!(matches!(done_rx.recv_timeout(Duration::from_millis(25)), Err(mpsc::RecvTimeoutError::Timeout)));
        drop(headers);
        assert!(done_rx.recv_timeout(Duration::from_secs(10)).unwrap());
        import.join().unwrap();
        pruning.join().unwrap();
    }

    #[tokio::test]
    async fn dependent_header_batch_matches_individual_durable_reachability() {
        use crate::{
            config::ConfigBuilder, consensus::test_consensus::TestConsensus, model::stores::reachability::ReachabilityStoreReader,
            params::SIMNET_PARAMS,
        };
        use kaspa_consensus_core::{api::ConsensusApi, block::Block, blockstatus::BlockStatus::StatusHeaderOnly};
        use kaspa_database::prelude::CachePolicy;

        let config = ConfigBuilder::new(SIMNET_PARAMS).build();
        let reference = TestConsensus::new(&config);
        let handles = reference.init();
        // Force the streaming validator to read through its pending reachability overlay.
        let mut candidate_config = config.clone();
        candidate_config.ram_scale = 0.00002;
        candidate_config.perf.block_processors_num_threads = 1;
        let candidate = TestConsensus::new(&candidate_config);
        let mut futures = Vec::new();
        let mut previous = [config.genesis.hash; 3];
        let mut hashes = vec![config.genesis.hash];
        // Alternate fork/partial-merge rows. Every child after the first row needs
        // data from two headers in the same batch; their pasts overlap without being equal.
        for row in 0..96 {
            let mut next = previous;
            for i in 0..3 {
                let hash = Hash::from((row * 3 + i + 1) as u64);
                let parents = if row == 0 { vec![config.genesis.hash] } else { vec![previous[i], previous[(i + 1) % 3]] };
                let block = Block::from_header(reference.build_header_with_parents(hash, parents));
                assert!(matches!(reference.validate_and_insert_block(block.clone()).block_task.await, Ok(StatusHeaderOnly)));
                futures.push(candidate.validate_and_insert_block(block));
                hashes.push(hash);
                next[i] = hash;
            }
            previous = next;
        }
        let candidate_handles = candidate.init();
        for f in futures {
            assert!(matches!(f.block_task.await, Ok(StatusHeaderOnly)));
            assert!(matches!(f.virtual_state_task.await, Ok(StatusHeaderOnly)));
        }
        let expected = reference.reachability_store().read().clone_with_new_cache(CachePolicy::Empty, CachePolicy::Empty);
        let actual = candidate.reachability_store().read().clone_with_new_cache(CachePolicy::Empty, CachePolicy::Empty);
        for hash in hashes {
            assert_eq!(expected.get_interval(hash).unwrap(), actual.get_interval(hash).unwrap());
            assert_eq!(expected.get_parent(hash).unwrap(), actual.get_parent(hash).unwrap());
            assert_eq!(expected.get_children(hash).unwrap(), actual.get_children(hash).unwrap());
            assert_eq!(expected.get_future_covering_set(hash).unwrap(), actual.get_future_covering_set(hash).unwrap());
        }
        reference.shutdown(handles);
        candidate.shutdown(candidate_handles);
    }

    #[tokio::test]
    async fn batched_siblings_validate_each_header_and_skip_failed_ancestors() {
        use crate::{config::ConfigBuilder, consensus::test_consensus::TestConsensus, errors::RuleError, params::SIMNET_PARAMS};
        use kaspa_consensus_core::{api::ConsensusApi, block::Block, blockstatus::BlockStatus::StatusHeaderOnly};

        let config = ConfigBuilder::new(SIMNET_PARAMS).edit_consensus_params(|p| p.skip_proof_of_work = false).build();
        let consensus = TestConsensus::new(&config);
        let sibling = consensus.build_header_with_parents(1.into(), vec![config.genesis.hash]);
        let mut results = Vec::new();
        // Queue the whole batch before starting the workers so it takes the ordered header path.
        // The later invalid parent crosses a streamed publication boundary.
        for id in 1..=208u64 {
            let mut header = sibling.clone();
            header.hash = id.into();
            match id {
                2 => header.blue_score += 1,
                3 => header.timestamp -= 1, // equal to the parent median
                5 => header.daa_score += 1,
                6 => header.bits -= 1,
                7 | 190 => header.parents_by_level.set_direct_parents(vec![2.into()]),
                _ => {}
            }
            let pow = kaspa_pow::State::new(&header);
            header.nonce = (0..).find(|&n| pow.check_pow(n).0 == (id != 4)).unwrap();
            let result = consensus.validate_and_insert_block(Block::from_header(header));
            results.push((id, result));
        }
        let handles = consensus.init();
        for (id, futures) in results {
            for result in [futures.block_task.await, futures.virtual_state_task.await] {
                let expected = match id {
                    2 => matches!(result, Err(RuleError::UnexpectedHeaderBlueScore(..))),
                    3 => matches!(result, Err(RuleError::TimeTooOld(..))),
                    4 => matches!(result, Err(RuleError::InvalidPoW)),
                    5 => matches!(result, Err(RuleError::UnexpectedHeaderDaaScore(..))),
                    6 => matches!(result, Err(RuleError::UnexpectedDifficulty(..))),
                    7 | 190 => matches!(result, Err(RuleError::InvalidParent(_))),
                    _ => matches!(result, Ok(StatusHeaderOnly)),
                };
                assert!(expected, "header {id} produced {result:?}");
            }
        }
        consensus.shutdown(handles);
    }
}
