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
            headers::DbHeadersStore,
            headers_selected_tip::{DbHeadersSelectedTipStore, HeadersSelectedTipStoreReader},
            pruning::{DbPruningStore, PruningStoreReader},
            reachability::{DbReachabilityStore, StagingReachabilityStore},
            relations::{DbRelationsStore, RelationsStoreReader},
            statuses::{DbStatusesStore, StatusesStore, StatusesStoreBatchExtensions, StatusesStoreReader},
        },
    },
    params::Params,
    pipeline::deps_manager::{BlockProcessingMessage, BlockTask, BlockTaskDependencyManager, TaskId},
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
use kaspa_consensusmanager::SessionLock;
use kaspa_database::prelude::{StoreResultExt, StoreResultUnitExt};
use kaspa_hashes::Hash;
use kaspa_utils::vec::VecExtensions;
use parking_lot::RwLock;
use rayon::ThreadPool;
use rocksdb::WriteBatch;
use std::sync::{Arc, atomic::Ordering};

use super::super::{MAX_INLINE_BLOCKS, ProcessingCounters};
use super::HeaderPow;

#[derive(Clone)]
pub struct HeaderProcessingContext {
    pub hash: Hash,
    pub header: Arc<Header>,
    pub pruning_point: Hash,
    pub block_level: BlockLevel,
    pub known_direct_parents: BlockHashes,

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

/// A batch holds at most 128 topologically ordered headers. The transitive past of each new
/// block, restricted to blocks newly inserted in this batch, fits in one word. All other
/// known parents predate the batch and therefore cannot contain any of its new blocks in their past.
#[derive(Default)]
struct HeaderBatchContext {
    sibling: Option<HeaderProcessingContext>,
    ancestry: BlockHashMap<(u128, u128)>,
}

impl HeaderBatchContext {
    fn insert(&mut self, hash: Hash, parents: &[Hash]) {
        let bit = 1u128 << self.ancestry.len();
        let past = parents.iter().filter_map(|p| self.ancestry.get(p)).fold(bit, |bits, &(_, past)| bits | past);
        self.ancestry.insert(hash, (bit, past));
    }

    fn is_ancestor(&self, ancestor: Hash, descendant: Hash) -> Option<bool> {
        Some(self.ancestry.get(&ancestor)?.0 & self.ancestry.get(&descendant)?.1 != 0)
    }
}

pub struct HeaderProcessor {
    // Channels
    receiver: Receiver<BlockProcessingMessage>,
    body_sender: Sender<BlockProcessingMessage>,

    // Thread pool
    pub(super) thread_pool: Arc<ThreadPool>,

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

    // Pruning lock
    pruning_lock: SessionLock,

    // Dependency manager
    task_manager: BlockTaskDependencyManager<Option<HeaderPow>>,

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
        Self {
            receiver,
            body_sender,
            thread_pool,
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

            task_manager: BlockTaskDependencyManager::new(),
            pruning_lock,
            counters,

            timestamp_deviation_tolerance: params.timestamp_deviation_tolerance,
            max_block_parents: params.max_block_parents(),
            mergeset_size_limit: params.mergeset_size_limit(),
            skip_proof_of_work: params.skip_proof_of_work,
            max_block_level: params.max_block_level,
            block_version: params.block_version(),
        }
    }

    pub fn worker(self: &Arc<HeaderProcessor>) {
        'receive: while let Ok(msg) = self.receiver.recv() {
            if matches!(&msg, BlockProcessingMessage::Process(t, ..) if t.is_ordinary() && t.block().is_header_only())
                && self.receiver.len() >= 16
            {
                let batch: Vec<_> = std::iter::once(msg).chain(self.receiver.try_iter().take(127)).collect();
                // The usual IBD stream arrives in topological order. Keep its context and commit
                // work on one thread while the pool prepares independent PoW checks.
                if Self::is_ordered_header_batch(&batch) {
                    self.task_manager.wait_for_idle();
                    self.process_header_batch(batch);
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

    fn process_header_batch(self: &Arc<Self>, batch: Vec<BlockProcessingMessage>) {
        let groups = batch.into_iter().chunks(4);
        let mut prepared = Vec::new();
        for group in &groups {
            let messages: Vec<_> = group.collect();
            let (sender, receiver) = crossbeam_channel::bounded(1);
            let processor = self.clone();
            self.thread_pool.spawn_fifo(move || {
                let group: Vec<_> = messages
                    .into_iter()
                    .map(|msg| {
                        let BlockProcessingMessage::Process(task, block_result, virtual_result) = msg else { unreachable!() };
                        let pow = processor.prepare_header_pow(&task.block().header);
                        if pow.as_ref().is_some_and(|pow| pow.meets_target || processor.skip_proof_of_work) {
                            processor.reachability_store.read().prefetch_empty_sets(task.block().hash());
                        }
                        (task, block_result, virtual_result, pow)
                    })
                    .collect();
                let _ = sender.send(group);
            });
            prepared.push(receiver);
        }

        let mut prune_guard = None;
        let mut batch_context = HeaderBatchContext::default();
        for group in prepared {
            let messages = match group.try_recv() {
                Ok(messages) => messages,
                Err(crossbeam_channel::TryRecvError::Empty) => {
                    // A queued pool task may itself be waiting for a pruning writer. Release
                    // the read lock before waiting for PoW, and discard state tied to that lock.
                    drop(prune_guard.take());
                    batch_context = HeaderBatchContext::default();
                    group.recv().unwrap()
                }
                Err(crossbeam_channel::TryRecvError::Disconnected) => panic!("header preparation worker exited"),
            };
            prune_guard.get_or_insert_with(|| self.pruning_lock.blocking_read());
            for (task, block_result, virtual_result, pow) in messages {
                let res = self.process_locked_header(&task, pow, Some(&mut batch_context));
                let _ = block_result.send(res.clone());
                let _ = virtual_result.send(res);
            }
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

    fn process_header(&self, task: &BlockTask, pow: Option<HeaderPow>) -> BlockProcessResult<BlockStatus> {
        let _prune_guard = self.pruning_lock.blocking_read();
        self.process_locked_header(task, pow, None)
    }

    fn process_locked_header(
        &self,
        task: &BlockTask,
        pow: Option<HeaderPow>,
        mut batch: Option<&mut HeaderBatchContext>,
    ) -> BlockProcessResult<BlockStatus> {
        let header = &task.block().header;
        let status_option = self.statuses_store.read().get(header.hash).optional().unwrap();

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
                let reused = batch.as_deref().and_then(|b| b.sibling.as_ref()).filter(|ctx| {
                    let previous = &ctx.header;
                    previous.parents_by_level == header.parents_by_level
                        && previous.blue_score == header.blue_score
                        && previous.blue_work == header.blue_work
                        && previous.daa_score == header.daa_score
                        && previous.bits == header.bits
                        && previous.timestamp <= header.timestamp
                        && ctx.pruning_point == self.pruning_point_store.read().pruning_point().unwrap()
                        && !self.ghostdag_store.has(header.hash).unwrap()
                });
                let ctx = if let Some(ctx) = reused {
                    // Every contextual field is derived from these same parents. A later
                    // timestamp passes the same lower bound. Recheck status since a concurrent
                    // body validation can invalidate a parent.
                    self.check_parents_exist(header)?;
                    self.counters.mergeset_counts.fetch_add(ctx.ghostdag_data().mergeset_size() as u64, Ordering::Relaxed);
                    HeaderProcessingContext { hash: header.hash, header: header.clone(), block_level, ..ctx.clone() }
                } else {
                    let ctx = self.validate_header(header, block_level, batch.as_deref())?;
                    if let Some(batch) = batch.as_mut() {
                        batch.sibling = Some(ctx.clone());
                    }
                    ctx
                };
                if let Some(batch) = batch {
                    batch.insert(ctx.hash, &ctx.known_direct_parents);
                }
                self.commit_header(ctx, header);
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
        self.ghostdag(&mut ctx, batch);
        self.pre_pow_validation(&mut ctx, header)?;

        if let Err(e) = self.post_pow_validation(&mut ctx, header) {
            self.statuses_store.write().set(ctx.hash, StatusInvalid).unwrap();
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
        let ghostdag_data = self.ghostdag_store.get_data(ctx.hash).optional().unwrap().unwrap_or_else(|| {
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

    fn commit_header(&self, ctx: HeaderProcessingContext, header: &Header) {
        let ghostdag_data = ctx.ghostdag_data.as_ref().unwrap();

        // Create a DB batch writer
        let mut batch = WriteBatch::default();

        //
        // Append-only stores: these require no lock and hence done first in order to reduce locking time
        //
        self.ghostdag_store.insert_batch(&mut batch, ctx.hash, ghostdag_data).unwrap();

        if let Some(window) = ctx.block_window_for_difficulty {
            self.block_window_cache_for_difficulty.insert(ctx.hash, window);
        }
        if let Some(window) = ctx.block_window_for_past_median_time {
            self.block_window_cache_for_past_median_time.insert(ctx.hash, window);
        }

        self.daa_excluded_store.insert_batch(&mut batch, ctx.hash, Arc::new(ctx.mergeset_non_daa.unwrap())).unwrap();
        self.headers_store.insert_batch(&mut batch, ctx.hash, ctx.header, ctx.block_level).unwrap();
        self.depth_store.insert_batch(&mut batch, ctx.hash, ctx.merge_depth_root.unwrap(), ctx.finality_point.unwrap()).unwrap();

        //
        // Reachability and header chain stores
        //

        // Create staging reachability store. We use an upgradable read here to avoid concurrent
        // staging reachability operations. PERF: we assume that reachability processing time << header processing
        // time, and thus serializing this part will do no harm. However this should be benchmarked. The
        // alternative is to create a separate ReachabilityProcessor and to manage things more tightly.
        let mut staging = StagingReachabilityStore::new(self.reachability_store.upgradable_read());
        let selected_parent = ghostdag_data.selected_parent;
        let mut reachability_mergeset = ghostdag_data.unordered_mergeset_without_selected_parent();
        reachability::add_block(&mut staging, ctx.hash, selected_parent, &mut reachability_mergeset).unwrap();

        // Non-append only stores need to use write locks.
        // Note we need to keep the lock write guards until the batch is written.
        let mut hst_write = self.headers_selected_tip_store.write();
        let prev_hst = hst_write.get().unwrap();
        if SortableBlock::new(ctx.hash, header.blue_work) > prev_hst
            && reachability::is_chain_ancestor_of(&staging, ctx.pruning_point, ctx.hash).unwrap()
        {
            // Hint reachability about the new tip.
            reachability::hint_virtual_selected_parent(&mut staging, ctx.hash).unwrap();
            hst_write.set_batch(&mut batch, SortableBlock::new(ctx.hash, header.blue_work)).unwrap();
        }

        //
        // Relations and statuses
        //

        let mut relations_write = self.relations_store.write();
        relations_write.insert_batch(&mut batch, ctx.hash, ctx.known_direct_parents.clone()).unwrap();

        // Write reachability relations. These relations are only needed during header pruning
        let mut reachability_relations_write = self.reachability_relations_store.write();
        reachability_relations_write.insert_batch(&mut batch, ctx.hash, ctx.known_direct_parents).unwrap();

        let statuses_write = self.statuses_store.set_batch(&mut batch, ctx.hash, StatusHeaderOnly).unwrap();

        // Write reachability data. Only at this brief moment the reachability store is locked for reads.
        // We take special care for this since reachability read queries are used throughout the system frequently.
        // Note we hold the lock until the batch is written
        let reachability_write = staging.commit(&mut batch).unwrap();

        // Flush the batch to the DB
        self.db.write(batch).unwrap();

        // Calling the drops explicitly after the batch is written in order to avoid possible errors.
        drop(reachability_write);
        drop(statuses_write);
        drop(reachability_relations_write);
        drop(relations_write);
        drop(hst_write);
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

        self.commit_header(ctx, &genesis_header);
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

    #[tokio::test]
    async fn batched_siblings_validate_each_header_and_skip_failed_ancestors() {
        use crate::{config::ConfigBuilder, consensus::test_consensus::TestConsensus, errors::RuleError, params::SIMNET_PARAMS};
        use kaspa_consensus_core::{api::ConsensusApi, block::Block, blockstatus::BlockStatus::StatusHeaderOnly};

        let config = ConfigBuilder::new(SIMNET_PARAMS).edit_consensus_params(|p| p.skip_proof_of_work = false).build();
        let consensus = TestConsensus::new(&config);
        let sibling = consensus.build_header_with_parents(1.into(), vec![config.genesis.hash]);
        let mut results = Vec::new();
        // Queue the whole batch before starting the workers so it takes the ordered header path.
        for id in 1..=24u64 {
            let mut header = sibling.clone();
            header.hash = id.into();
            match id {
                2 => header.blue_score += 1,
                3 => header.timestamp -= 1, // equal to the parent median
                5 => header.daa_score += 1,
                6 => header.bits -= 1,
                7 => header.parents_by_level.set_direct_parents(vec![2.into()]),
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
                    7 => matches!(result, Err(RuleError::InvalidParent(_))),
                    _ => matches!(result, Ok(StatusHeaderOnly)),
                };
                assert!(expected, "header {id} produced {result:?}");
            }
        }
        consensus.shutdown(handles);
    }
}
