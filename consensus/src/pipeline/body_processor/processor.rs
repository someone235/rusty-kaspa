use crate::{
    consensus::{
        services::{ConsensusServices, DbWindowManager},
        storage::ConsensusStorage,
    },
    errors::{BlockProcessResult, RuleError},
    model::{
        services::reachability::MTReachabilityService,
        stores::{
            DB,
            block_transactions::DbBlockTransactionsStore,
            ghostdag::DbGhostdagStore,
            headers::DbHeadersStore,
            reachability::DbReachabilityStore,
            statuses::{DbStatusesStore, StatusesStore, StatusesStoreBatchExtensions, StatusesStoreReader},
            tips::{DbTipsStore, TipsStore},
        },
    },
    pipeline::{
        MAX_INLINE_BLOCKS, ProcessingCounters,
        deps_manager::{
            BlockProcessingMessage, BlockResultSender, BlockTask, BlockTaskDependencyManager, TaskId, VirtualStateProcessingMessage,
        },
    },
    processes::{coinbase::CoinbaseManager, transaction_validator::TransactionValidator},
};
use crossbeam_channel::{Receiver, Sender};
use kaspa_consensus_core::{
    BlockHashSet, KType,
    block::Block,
    blockstatus::BlockStatus::{self, StatusHeaderOnly, StatusInvalid},
    config::{genesis::GenesisBlock, params::Params},
    mass::{BlockLaneLimits, BlockMassLimits, Mass, MassCalculator},
    tx::Transaction,
};
use kaspa_consensus_notify::{
    notification::{BlockAddedNotification, Notification},
    root::ConsensusNotificationRoot,
};
use kaspa_consensusmanager::SessionLock;
use kaspa_database::prelude::StoreResultExt;
use kaspa_hashes::Hash;
use kaspa_notify::notifier::Notify;
use kaspa_utils::mem_size::MemSizeEstimator;
use parking_lot::RwLock;
use rayon::{ThreadPool, prelude::*};
use rocksdb::WriteBatch;
use std::sync::{Arc, atomic::Ordering};

const CPU_BATCH_BLOCKS: usize = 256;
const CPU_BATCH_BYTES: usize = 4 * 1024 * 1024;

pub(super) type BodyJob = (BlockTask, BlockResultSender, BlockResultSender);

pub struct BlockBodyProcessor {
    // Channels
    receiver: Receiver<BlockProcessingMessage>,
    sender: Sender<VirtualStateProcessingMessage>,

    // Thread pool
    pub(super) thread_pool: Arc<ThreadPool>,

    // DB
    db: Arc<DB>,

    // Config
    pub(super) block_mass_limits: BlockMassLimits,
    pub(super) block_lane_limits: BlockLaneLimits,
    pub(super) genesis: GenesisBlock,
    pub(super) _ghostdag_k: KType,

    // Stores
    pub(super) statuses_store: Arc<RwLock<DbStatusesStore>>,
    pub(super) _ghostdag_store: Arc<DbGhostdagStore>,
    pub(super) _headers_store: Arc<DbHeadersStore>,
    pub(super) block_transactions_store: Arc<DbBlockTransactionsStore>,
    pub(super) body_tips_store: Arc<RwLock<DbTipsStore>>,

    #[cfg(feature = "cuda-schnorr")]
    pub(super) virtual_stores: Arc<RwLock<crate::model::stores::virtual_state::VirtualStores>>,

    // Managers and services
    pub(super) _reachability_service: MTReachabilityService<DbReachabilityStore>,
    pub(super) coinbase_manager: CoinbaseManager,
    pub(crate) mass_calculator: MassCalculator,
    pub(super) transaction_validator: TransactionValidator,
    pub(super) window_manager: DbWindowManager,

    // Pruning lock
    pruning_lock: SessionLock,

    // Dependency manager
    task_manager: BlockTaskDependencyManager,

    // Notifier
    notification_root: Arc<ConsensusNotificationRoot>,

    // Counters
    counters: Arc<ProcessingCounters>,
}

impl BlockBodyProcessor {
    pub fn new(
        receiver: Receiver<BlockProcessingMessage>,
        sender: Sender<VirtualStateProcessingMessage>,
        thread_pool: Arc<ThreadPool>,

        params: &Params,
        db: Arc<DB>,
        storage: &Arc<ConsensusStorage>,
        services: &Arc<ConsensusServices>,

        pruning_lock: SessionLock,
        notification_root: Arc<ConsensusNotificationRoot>,
        counters: Arc<ProcessingCounters>,
    ) -> Self {
        Self {
            receiver,
            sender,
            thread_pool,
            db,

            block_mass_limits: params.block_mass_limits,
            block_lane_limits: params.block_lane_limits,
            genesis: params.genesis.clone(),
            _ghostdag_k: params.ghostdag_k(),

            statuses_store: storage.statuses_store.clone(),
            _ghostdag_store: storage.ghostdag_store.clone(),
            _headers_store: storage.headers_store.clone(),
            block_transactions_store: storage.block_transactions_store.clone(),
            body_tips_store: storage.body_tips_store.clone(),

            #[cfg(feature = "cuda-schnorr")]
            virtual_stores: storage.virtual_stores.clone(),
            _reachability_service: services.reachability_service.clone(),
            coinbase_manager: services.coinbase_manager.clone(),
            mass_calculator: services.mass_calculator.clone(),
            transaction_validator: services.transaction_validator.clone(),
            window_manager: services.window_manager.clone(),

            pruning_lock,
            task_manager: BlockTaskDependencyManager::new(),
            notification_root,
            counters,
        }
    }

    pub fn worker(self: &Arc<BlockBodyProcessor>) {
        #[cfg(feature = "cuda-schnorr")]
        let mut outputs = super::recent_outputs::RecentOutputs::default();
        while let Ok(BlockProcessingMessage::Process(task, block_result, virtual_result)) = self.receiver.recv() {
            if !task.is_ordinary() || self.receiver.len() < 8 {
                self.queue_job((task, block_result, virtual_result));
                continue;
            }
            let mut jobs = vec![(task, block_result, virtual_result)];
            let mut exiting = false;
            #[cfg(feature = "cuda-schnorr")]
            let device = !kaspa_txscript::schnorr_accelerator_unavailable();
            #[cfg(not(feature = "cuda-schnorr"))]
            let device = false;
            let batch_size = if device { 1536 } else { CPU_BATCH_BLOCKS };
            for msg in self.receiver.try_iter().take(batch_size - 1) {
                match msg {
                    BlockProcessingMessage::Process(task, block_result, virtual_result) => {
                        jobs.push((task, block_result, virtual_result))
                    }
                    BlockProcessingMessage::Exit => {
                        exiting = true;
                        break;
                    }
                }
            }
            self.task_manager.wait_for_idle();
            #[cfg(feature = "cuda-schnorr")]
            let verification = device.then(|| outputs.prepare(self, &jobs)).flatten();
            let masses = self.try_commit_batch(&jobs);
            #[cfg(feature = "cuda-schnorr")]
            if let Some(verification) = verification {
                // No store or pruning guard is held here. A disconnected worker simply
                // leaves the signature cache cold for downstream validation.
                let _ = verification.recv();
            }
            if let Some(masses) = masses {
                let mut committed = Vec::with_capacity(jobs.len());
                for ((task, block_result, virtual_result), mass) in jobs.into_iter().zip(masses) {
                    self.report_body(task.block(), mass);
                    let _ = block_result.send(Ok(BlockStatus::StatusUTXOPendingVerification));
                    committed.push((task.block().hash(), virtual_result));
                }
                self.sender.send(VirtualStateProcessingMessage::CommittedBatch(committed)).unwrap();
            } else {
                for job in jobs {
                    self.queue_job(job);
                }
            }
            if exiting {
                break;
            }
        }

        // Wait until all workers are idle before exiting
        self.task_manager.wait_for_idle();

        // Pass the exit signal on to the following processor
        self.sender.send(VirtualStateProcessingMessage::Exit).unwrap();
    }

    fn queue_job(self: &Arc<Self>, (task, block_result, virtual_result): BodyJob) {
        if let Some(id) = self.task_manager.register(task, block_result, virtual_result, false) {
            let processor = self.clone();
            self.thread_pool.spawn(move || processor.queue_block(id));
        }
    }

    /// Check independent bodies on the pool, then publish consecutive ready bodies in one atomic write.
    /// Duplicate, missing-parent, trusted and invalid bodies take the usual per-block path.
    fn try_commit_batch(self: &Arc<Self>, jobs: &[BodyJob]) -> Option<Vec<Mass>> {
        if jobs.iter().any(|(task, ..)| !task.is_ordinary()) {
            return None;
        }
        let mut bytes = 0usize;
        for (task, ..) in jobs {
            for tx in task.block().transactions.iter() {
                bytes = bytes.checked_add(tx.estimate_mem_bytes())?;
                if bytes > if cfg!(feature = "cuda-schnorr") { 3 * CPU_BATCH_BYTES } else { CPU_BATCH_BYTES } {
                    return None;
                }
            }
        }
        // A pool worker could already be waiting behind a pruning writer. Finish the
        // independent work before holding the coordinator's pruning read guard.
        let masses: Option<Vec<_>> = self.thread_pool.install(|| {
            jobs.par_iter().with_min_len(8).map(|(task, ..)| self.validate_body_in_isolation(task.block()).ok()).collect()
        });
        let masses = masses?;
        let _prune = self.pruning_lock.blocking_read();
        {
            let statuses = self.statuses_store.read();
            let mut earlier = BlockHashSet::default();
            for (task, ..) in jobs {
                let block = task.block();
                if statuses.get(block.hash()).unwrap() != StatusHeaderOnly
                    || !block.header.direct_parents().iter().all(|parent| {
                        earlier.contains(parent) || statuses.get(*parent).optional().unwrap().is_some_and(|s| s.has_block_body())
                    })
                    || !earlier.insert(block.hash())
                {
                    return None;
                }
            }
        }
        for (task, ..) in jobs {
            self.validate_body_with_known_parents(task.block()).ok()?;
        }
        let mut batch = WriteBatch::default();
        for (task, ..) in jobs {
            let block = task.block();
            self.block_transactions_store.insert_batch(&mut batch, block.hash(), block.transactions.clone()).unwrap();
        }
        let mut tips = self.body_tips_store.write();
        tips.add_tips_batch(&mut batch, jobs.iter().map(|(t, ..)| (t.block().hash(), t.block().header.direct_parents()))).unwrap();
        let mut statuses = self.statuses_store.write();
        for (task, ..) in jobs {
            let block = task.block();
            statuses.set_batch(&mut batch, block.hash(), BlockStatus::StatusUTXOPendingVerification).unwrap();
        }
        self.db.write(batch).unwrap();
        Some(masses)
    }

    fn queue_block(self: &Arc<BlockBodyProcessor>, mut task_id: TaskId) {
        for _ in 0..MAX_INLINE_BLOCKS {
            let Some((task, ())) = self.task_manager.try_begin(task_id, ()) else { return };
            let res = self.process_body(task.block(), task.is_trusted());

            let dependent_tasks = self.task_manager.end(task, |task, block_result_transmitter, virtual_state_result_transmitter| {
                let _ = block_result_transmitter.send(res.clone());
                if res.is_err() || !task.requires_virtual_processing() {
                    // We don't care if receivers were dropped
                    let _ = virtual_state_result_transmitter.send(res.clone());
                } else {
                    self.sender.send(VirtualStateProcessingMessage::Process(task, virtual_state_result_transmitter)).unwrap();
                }
            });

            let mut ready = dependent_tasks.into_iter();
            let Some((next, ())) = ready.next() else { return };
            for (dep, ()) in ready {
                let processor = self.clone();
                self.thread_pool.spawn(move || processor.queue_block(dep));
            }
            task_id = next;
        }
        let processor = self.clone();
        self.thread_pool.spawn_fifo(move || processor.queue_block(task_id));
    }

    fn process_body(self: &Arc<BlockBodyProcessor>, block: &Block, is_trusted: bool) -> BlockProcessResult<BlockStatus> {
        let _prune_guard = self.pruning_lock.blocking_read();
        let status = self.statuses_store.read().get(block.hash()).unwrap();
        match status {
            StatusInvalid => return Err(RuleError::KnownInvalid),
            StatusHeaderOnly => {} // Proceed to body processing
            _ if status.has_block_body() => return Ok(status),
            _ => panic!("unexpected block status {status:?}"),
        }

        let mass = match self.validate_body(block, is_trusted) {
            Ok(mass) => mass,
            Err(e) => {
                // We mark invalid blocks with status StatusInvalid except in the
                // case of the following errors:
                // MissingParents - If we got MissingParents the block shouldn't be
                // considered as invalid because it could be added later on when its
                // parents are present.
                // BadMerkleRoot - if we get BadMerkleRoot we shouldn't mark the
                // block as invalid because later on we can get the block with
                // transactions that fits the merkle root.
                // PrunedBlock - PrunedBlock is an error that rejects a block body and
                // not the block as a whole, so we shouldn't mark it as invalid.
                if !matches!(e, RuleError::BadMerkleRoot(_, _) | RuleError::MissingParents(_) | RuleError::PrunedBlock) {
                    self.statuses_store.write().set(block.hash(), BlockStatus::StatusInvalid).unwrap();
                }
                return Err(e);
            }
        };

        self.commit_body(block.hash(), block.header.direct_parents(), block.transactions.clone());

        self.report_body(block, mass);
        Ok(BlockStatus::StatusUTXOPendingVerification)
    }

    fn report_body(&self, block: &Block, mass: Mass) {
        // Send a BlockAdded notification
        self.notification_root
            .notify(Notification::BlockAdded(BlockAddedNotification::new(block.to_owned())))
            .expect("expecting an open unbounded channel");

        // Report counters
        self.counters.body_counts.fetch_add(1, Ordering::Relaxed);
        self.counters.txs_counts.fetch_add(block.transactions.len() as u64, Ordering::Relaxed);
        self.counters.storage_mass_counts.fetch_add(mass.contextual.storage_mass, Ordering::Relaxed);
        self.counters.compute_mass_counts.fetch_add(mass.non_contextual.compute_mass, Ordering::Relaxed);
        self.counters.transient_mass_counts.fetch_add(mass.non_contextual.transient_mass, Ordering::Relaxed);
    }

    fn validate_body(self: &Arc<BlockBodyProcessor>, block: &Block, is_trusted: bool) -> BlockProcessResult<Mass> {
        let mass = self.validate_body_in_isolation(block)?;
        if !is_trusted {
            self.validate_body_in_context(block)?;
        } else {
            self.validate_trusted_body_in_context(block)?;
        }
        Ok(mass)
    }

    fn commit_body(self: &Arc<BlockBodyProcessor>, hash: Hash, parents: &[Hash], transactions: Arc<Vec<Transaction>>) {
        let mut batch = WriteBatch::default();

        // This is an append only store so it requires no lock.
        self.block_transactions_store.insert_batch(&mut batch, hash, transactions).unwrap();

        let mut body_tips_write_guard = self.body_tips_store.write();
        body_tips_write_guard.add_tip_batch(&mut batch, hash, parents).unwrap();
        let statuses_write_guard =
            self.statuses_store.set_batch(&mut batch, hash, BlockStatus::StatusUTXOPendingVerification).unwrap();

        self.db.write(batch).unwrap();

        // Calling the drops explicitly after the batch is written in order to avoid possible errors.
        drop(statuses_write_guard);
        drop(body_tips_write_guard);
    }

    pub fn process_genesis(self: &Arc<BlockBodyProcessor>) {
        // Init tips store
        let mut batch = WriteBatch::default();
        let mut body_tips_write_guard = self.body_tips_store.write();
        body_tips_write_guard.init_batch(&mut batch, &[]).unwrap();
        self.db.write(batch).unwrap();
        drop(body_tips_write_guard);

        // Write the genesis body
        self.commit_body(self.genesis.hash, &[], Arc::new(self.genesis.build_genesis_transactions()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{config::ConfigBuilder, consensus::test_consensus::TestConsensus, params::SIMNET_PARAMS};
    use kaspa_consensus_core::api::ConsensusApi;

    fn job(block: Block) -> BodyJob {
        let (block_result, _) = tokio::sync::oneshot::channel();
        let (virtual_result, _) = tokio::sync::oneshot::channel();
        (BlockTask::Ordinary { block }, block_result, virtual_result)
    }

    #[tokio::test]
    async fn body_batch_publishes_only_after_all_bodies_are_ready() {
        let config = ConfigBuilder::new(SIMNET_PARAMS).skip_proof_of_work().build();
        let consensus = TestConsensus::new(&config);
        let handles = consensus.init();
        let mut blocks = Vec::new();
        let mut parent = config.genesis.hash;
        for id in 1..=4u64 {
            let block = consensus.build_block_with_parents_and_transactions(id.into(), vec![parent], vec![]).to_immutable();
            consensus.validate_and_insert_block(Block::from_header_arc(block.header.clone())).block_task.await.unwrap();
            parent = block.hash();
            blocks.push(block);
        }

        let processor = consensus.block_body_processor();
        let reversed: Vec<_> = blocks.iter().rev().cloned().map(job).collect();
        assert!(processor.try_commit_batch(&reversed).is_none());
        let mut bad_merkle: Vec<_> = blocks.iter().cloned().map(job).collect();
        bad_merkle[3] = job(Block::from_arcs(blocks[3].header.clone(), blocks[0].transactions.clone()));
        assert!(processor.try_commit_batch(&bad_merkle).is_none());
        for block in &blocks {
            assert_eq!(consensus.block_status(block.hash()), StatusHeaderOnly);
            assert!(!processor.block_transactions_store.has(block.hash()).unwrap());
        }
        let ordered: Vec<_> = blocks.iter().cloned().map(job).collect();
        assert_eq!(processor.try_commit_batch(&ordered).unwrap().len(), blocks.len());
        assert!(processor.try_commit_batch(&ordered).is_none());
        for block in &blocks {
            assert_eq!(consensus.block_status(block.hash()), BlockStatus::StatusUTXOPendingVerification);
            assert!(processor.block_transactions_store.has(block.hash()).unwrap());
        }
        consensus.shutdown(handles);
    }
}
