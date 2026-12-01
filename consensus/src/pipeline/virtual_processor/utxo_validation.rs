use super::{VirtualStateProcessor, bounds::SeqCommitBounds, processor::ChainCommits};
// Variants are imported from the concrete enum: `crate::errors::RuleError` is a type
// alias (hasher pinned), and variants cannot be `use`d through a type alias.
use crate::{
    errors::BlockProcessResult,
    model::stores::{
        block_transactions::BlockTransactionsStoreReader,
        daa::DaaStoreReader,
        ghostdag::{CompactGhostdagData, GhostdagData, GhostdagStoreReader},
        headers::HeaderStoreReader,
        statuses::StatusesStoreReader,
        utxo_set::DbUtxoSetStore,
    },
    processes::{
        pruning::PruningPointReply,
        transaction_validator::{
            errors::{TxResult, TxRuleError},
            tx_validation_in_utxo_context::TxValidationFlags,
        },
    },
};
use kaspa_consensus_core::errors::block::RuleError::{
    BadAcceptedIDMerkleRoot, BadCoinbaseTransaction, BadUTXOCommitment, InvalidTransactionsInUtxoContext, WrongHeaderPruningPoint,
    WrongSelectedParentOrder,
};
use kaspa_consensus_core::{
    BlockHashMap, BlockHashSet, HashMapCustomHasher,
    acceptance_data::{AcceptedTxEntry, MergesetBlockAcceptanceData},
    api::args::TransactionValidationArgs,
    coinbase::*,
    hashing,
    header::Header,
    muhash::MuHashExtensions,
    tx::{
        MutableTransaction, PopulatedTransaction, Transaction, TransactionOutpoint, UtxoEntry, ValidatedTransaction,
        VerifiableTransaction,
    },
    utxo::{
        utxo_diff::UtxoDiff,
        utxo_view::{UtxoView, UtxoViewComposition},
    },
};
use kaspa_core::{info, trace};
use kaspa_database::prelude::PreparedValue;
use kaspa_hashes::Hash;
use kaspa_muhash::MuHash;
use kaspa_smt_store::processor::ChainBranchAbsences;
use kaspa_utils::{mem_size::MemSizeEstimator, refs::Refs};

use crate::model::services::seq_commit_accessor::SeqCommitAccessor;
use rayon::prelude::*;
use smallvec::SmallVec;
use std::{iter::once, ops::Deref, sync::Arc};

/// Per-lane activity and miner payload data extracted from a mergeset.
pub(super) struct MergesetSeqData {
    /// One lane key and Merkle digest per lane, in lane-ID order.
    lane_digests: Vec<(Hash, Hash)>,
    /// Root of the miner payload leaves in mergeset order.
    pub miner_payload_root: Hash,
}

/// A resolved lane update ready for SMT processing.
pub(super) struct ResolvedLaneUpdate {
    pub lane_key: kaspa_smt_store::LaneKey,
    pub new_tip: Hash,
    /// True if this lane had no active canonical version (new or reactivated).
    pub is_new: bool,
}

/// Selected-parent state the current block inherits when building its seq_commit.
pub(super) struct ParentBlockSeqState {
    /// `accepted_id_merkle_root` of the selected parent.
    pub seq_commit: Hash,
    pub blue_score: u64,
    pub lanes_root: Hash,
    pub active_lanes_count: u64,
}

/// A context for processing the UTXO state of a block with respect to its selected parent.
/// Note this can also be the virtual block.
pub(super) struct UtxoProcessingContext<'a> {
    pub ghostdag_data: Refs<'a, GhostdagData>,
    pub multiset_hash: MuHash,
    pub mergeset_diff: PreparedValue<Arc<UtxoDiff>>,
    pub mergeset_acceptance_data: Vec<MergesetBlockAcceptanceData>,
    pub mergeset_rewards: BlockHashMap<BlockRewardData>,
    pub pruning_sample_from_pov: Option<Hash>,
    prepared_seq_data: Option<MergesetSeqData>,
    checked_coinbase: Option<CheckedCoinbase>,
}

impl<'a> UtxoProcessingContext<'a> {
    pub fn new(ghostdag_data: Refs<'a, GhostdagData>, selected_parent_multiset_hash: MuHash) -> Self {
        let mergeset_size = ghostdag_data.mergeset_size();
        Self {
            ghostdag_data,
            multiset_hash: selected_parent_multiset_hash,
            mergeset_diff: PreparedValue::new(Arc::default()),

            mergeset_rewards: BlockHashMap::with_capacity(mergeset_size),
            mergeset_acceptance_data: Vec::with_capacity(mergeset_size),
            pruning_sample_from_pov: Default::default(),
            prepared_seq_data: None,
            checked_coinbase: None,
        }
    }

    pub fn selected_parent(&self) -> Hash {
        self.ghostdag_data.selected_parent
    }
}

struct LookaheadBody {
    hash: Hash,
    transactions: std::sync::Arc<Vec<Transaction>>,
    accepting_daa: Option<u64>,
    selected: bool,
    validation: Option<ValidationContext>,
}

pub(super) struct PreparedBlock {
    signatures_cached: bool,
    delta: Option<PreparedDelta>,
    verified: Option<VerifiedBlock>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct ValidationContext {
    pov_daa_score: u64,
    block_daa_score: u64,
    selected_parent: Hash,
}

impl ValidationContext {
    fn covers(self, current: Self, selected: bool) -> bool {
        self == current
            || (selected
                && self.block_daa_score == current.block_daa_score
                && self.pov_daa_score <= current.pov_daa_score
                && (self.pov_daa_score as i64) <= (current.pov_daa_score as i64))
    }
}

/// Successful full checks for the exact immutable transaction objects, input UTXOs and chain context.
struct VerifiedBlock {
    transactions: std::sync::Arc<Vec<Transaction>>,
    context: ValidationContext,
    inputs_and_fees: Vec<VerifiedInput>,
}

struct VerifiedInput {
    entry: UtxoEntry,
    fee: u64,
    storage_mass: u64,
}

impl VerifiedBlock {
    fn check_inputs<'a>(
        &self,
        txs: &'a [Transaction],
        view: &impl UtxoView,
        context: ValidationContext,
        mut accept: impl FnMut(&'a Transaction, UtxoEntry, u64, u32),
    ) -> bool {
        if self.context != context || !std::ptr::eq(txs, self.transactions.as_slice()) {
            return false;
        }
        for (i, (tx, checked)) in txs[1..].iter().zip(&self.inputs_and_fees).enumerate() {
            let [input] = tx.inputs.as_slice() else {
                return false;
            };
            let Some(entry) = view.get(&input.previous_outpoint) else {
                return false;
            };
            if entry != checked.entry || tx.storage_mass() != checked.storage_mass {
                return false;
            }
            accept(tx, entry, checked.fee, (i + 1) as u32);
        }
        true
    }

    fn replay<'a>(
        &self,
        txs: &'a [Transaction],
        view: &impl UtxoView,
        context: ValidationContext,
    ) -> Option<Vec<(ValidatedTransaction<'a>, u32)>> {
        let mut accepted = Vec::new();
        self.check_inputs(txs, view, context, |tx, entry, fee, index| {
            accepted.push((ValidatedTransaction::new(PopulatedTransaction::new(tx, vec![entry]), fee), index));
        })
        .then_some(accepted)
    }
}

/// The speculative standard-script path has already established that there is exactly one input.
struct SingleInput<'a>(&'a Transaction, &'a UtxoEntry);

impl VerifiableTransaction for SingleInput<'_> {
    fn tx(&self) -> &Transaction {
        self.0
    }
    fn populated_input(&self, index: usize) -> (&kaspa_consensus_core::tx::TransactionInput, &UtxoEntry) {
        (&self.0.inputs[index], self.1)
    }
    fn utxo(&self, index: usize) -> Option<&UtxoEntry> {
        (index == 0).then_some(self.1)
    }
}

struct PreparedDelta {
    transactions: std::sync::Arc<Vec<Transaction>>,
    daa_score: u64,
    selected: bool,
    inputs: Vec<UtxoEntry>,
    multiset: MuHash,
}

impl PreparedDelta {
    fn matches(&self, daa_score: u64, accepted: &[(ValidatedTransaction<'_>, u32)]) -> bool {
        self.daa_score == daa_score
            && self.inputs.len() == accepted.len()
            && self.inputs.iter().zip(accepted).enumerate().all(|(i, (expected, (tx, index)))| {
                *index as usize == i + 1
                    && std::ptr::eq(tx.tx, &self.transactions[i + 1])
                    && tx.entries.as_slice() == std::slice::from_ref(expected)
            })
    }
}

#[derive(Default)]
pub(super) struct BlockLookahead {
    ready: Option<crossbeam_channel::Receiver<PreparedGroup>>,
}

#[derive(Default)]
pub(super) struct PreparedGroup {
    previous_bodies: Arc<[LookaheadBody]>,
    pub blocks: BlockHashMap<PreparedBlock>,
    pub mergesets: BlockHashMap<PreparedMergeset>,
}

struct CheckedCoinbase {
    block: Arc<Vec<Transaction>>,
    storage_mass: u64,
    excluded: Arc<BlockHashSet>,
}

/// A mergeset whose non-coinbase transactions all passed validation at their predicted inputs.
/// The coordinator repeats its external UTXO reads before adopting the worker's results.
pub(super) struct PreparedMergeset {
    ghostdag: Arc<GhostdagData>,
    daa_score: u64,
    external_inputs: Vec<(TransactionOutpoint, UtxoEntry)>,
    bodies: Vec<(Hash, Arc<Vec<Transaction>>, Vec<u64>)>,
    diff: PreparedValue<Arc<UtxoDiff>>,
    multiset: MuHash,
    rewards: BlockHashMap<BlockRewardData>,
    acceptance: Vec<MergesetBlockAcceptanceData>,
    seq_data: MergesetSeqData,
    checked_coinbase: Option<CheckedCoinbase>,
}

impl PreparedMergeset {
    pub(super) fn apply(
        self,
        processor: &VirtualStateProcessor,
        ctx: &mut UtxoProcessingContext,
        view: &impl UtxoView,
        daa_score: u64,
    ) -> bool {
        if !self.matches(ctx.ghostdag_data.as_ref(), daa_score, view, |hash| processor.block_transactions_store.get(hash).ok()) {
            return false;
        }
        ctx.mergeset_diff = self.diff;
        ctx.multiset_hash.combine(&self.multiset);
        ctx.mergeset_rewards = self.rewards;
        ctx.mergeset_acceptance_data = self.acceptance;
        ctx.prepared_seq_data = Some(self.seq_data);
        ctx.checked_coinbase = self.checked_coinbase;
        true
    }

    fn matches(
        &self,
        ghostdag: &GhostdagData,
        daa_score: u64,
        view: &impl UtxoView,
        mut body: impl FnMut(Hash) -> Option<Arc<Vec<Transaction>>>,
    ) -> bool {
        if daa_score != self.daa_score || !std::ptr::eq(self.ghostdag.as_ref(), ghostdag) {
            return false;
        }
        for (hash, txs, masses) in &self.bodies {
            let Some(actual) = body(*hash) else { return false };
            if !Arc::ptr_eq(txs, &actual) || actual[1..].iter().zip(masses).any(|(tx, &mass)| tx.storage_mass() != mass) {
                return false;
            }
        }
        if self.external_inputs.iter().any(|(outpoint, expected)| view.get(outpoint).as_ref() != Some(expected)) {
            return false;
        }
        true
    }

    /// A spend can depend on an earlier body in this mergeset or on the selected-parent view.
    fn record_input(
        diff: &UtxoDiff,
        external: &mut Vec<(TransactionOutpoint, UtxoEntry)>,
        outpoint: TransactionOutpoint,
        entry: &UtxoEntry,
    ) -> bool {
        if let Some(created) = diff.add.get(&outpoint) {
            return created == entry;
        }
        if diff.remove.contains_key(&outpoint) {
            return false;
        }
        external.push((outpoint, entry.clone()));
        true
    }
}

impl BlockLookahead {
    pub(super) fn finish(&mut self) -> PreparedGroup {
        self.ready.take().map(|ready| ready.recv().unwrap()).unwrap_or_default()
    }
}

impl VirtualStateProcessor {
    /// Prepare signature-cache entries and UTXO multiset deltas while earlier chain blocks are applied.
    /// Input entries and transaction acceptance are always checked against the actual view at application time.
    pub(super) fn prepare_chain_blocks(
        self: &Arc<Self>,
        chain: &[(Hash, Hash)],
        base: &DbUtxoSetStore,
        diff: Arc<parking_lot::RwLock<UtxoDiff>>,
        previous: &PreparedGroup,
    ) -> BlockLookahead {
        if chain.len() < 4 || self.thread_pool.current_thread_index().is_some() {
            return BlockLookahead::default();
        }
        let chain: SmallVec<[_; 32]> = chain.iter().copied().collect();
        let base = base.clone();
        let previous_bodies = previous.previous_bodies.clone();
        let processor = Arc::clone(self);
        let (done, ready) = crossbeam_channel::bounded(1);
        self.thread_pool.spawn(move || {
            let (current_bodies, chain_blocks) = processor.lookahead_inputs(&chain);
            if current_bodies.len() < 2 {
                let _ = done.send(PreparedGroup::default());
                return;
            }
            let transactions_by_id: BlockHashMap<_> = previous_bodies
                .iter()
                .chain(current_bodies.iter())
                // Only selected-parent coinbases can create outputs. Side-block coinbases
                // may have the same transaction ID as a selected coinbase at another DAA score.
                .flat_map(|body| body.transactions.iter().skip(usize::from(!body.selected)).map(|tx| (tx.id(), (tx, body.accepting_daa))))
                .collect();
            let mut prepared: Vec<_> = current_bodies
                .par_iter()
                .map(|body| (body.hash, processor.prepare_lookahead_body(body, &base, &diff, &transactions_by_id)))
                .collect();
            prepared.par_chunks_mut(16).for_each(|group| {
                let mut deltas: SmallVec<[_; 16]> =
                    group.iter_mut().filter_map(|(_, b)| b.delta.as_mut().map(|d| &mut d.multiset)).collect();
                MuHash::batch_normalize(&mut deltas);
            });
            let blocks: BlockHashMap<_> = prepared.into_iter().collect();
            let mergesets = chain_blocks
                .into_par_iter()
                .filter_map(|(hash, daa, ghostdag)| {
                    processor.prepare_mergeset(hash, ghostdag, daa, &blocks).map(|mergeset| (hash, mergeset))
                })
                .collect::<Vec<_>>()
                .into_iter()
                .collect();
            let _ = done.send(PreparedGroup { blocks, mergesets, previous_bodies: Arc::clone(&current_bodies) });
        });
        BlockLookahead { ready: Some(ready) }
    }

    fn prepare_lookahead_body(
        &self,
        body: &LookaheadBody,
        base: &DbUtxoSetStore,
        diff: &parking_lot::RwLock<UtxoDiff>,
        transactions_by_id: &BlockHashMap<(&Transaction, Option<u64>)>,
    ) -> PreparedBlock {
        let txs = &body.transactions;
        let (daa_score, validation) = (body.accepting_daa, body.validation);
        // The coordinator can advance during preparation. These are funding hints;
        // adoption compares each read with the ordered, authoritative UTXO view.
        let changes = diff.read();
        let entries: Vec<_> = txs[1..]
            .iter()
            .map(|tx| {
                let [input] = tx.inputs.as_slice() else { return None };
                if input.signature_script.len() != 66 {
                    return None;
                }
                let prev = &input.previous_outpoint;
                if let Some(entry) = changes.add.get(prev) {
                    return (entry.script_public_key.script().len() == 34).then(|| entry.clone());
                }
                if changes.remove.contains_key(prev) {
                    return None;
                }
                if let Some((source, score)) = transactions_by_id.get(&prev.transaction_id)
                    && let (Some(output), Some(score)) = (source.outputs.get(prev.index as usize), score)
                {
                    return (output.script_public_key.script().len() == 34).then(|| {
                        UtxoEntry::new(
                            output.value,
                            output.script_public_key.clone(),
                            *score,
                            source.is_coinbase(),
                            output.covenant.map(|c| c.covenant_id),
                        )
                    });
                }
                let entry = base.get(prev)?;
                (entry.script_public_key.script().len() == 34).then_some(entry)
            })
            .collect();
        drop(changes);
        let cpu_preverification = kaspa_txscript::schnorr_accelerator_unavailable();
        #[cfg(feature = "cuda-schnorr")]
        let scripts_checked = !cpu_preverification && self.transaction_validator.body_scripts_checked(txs, &entries);
        #[cfg(not(feature = "cuda-schnorr"))]
        let scripts_checked = false;
        if cpu_preverification {
            self.transaction_validator.preverify_p2pk_batch(&txs[1..], &entries);
        }
        let mut signatures_cached = true;
        let mut inputs_and_fees = Vec::new();
        for (tx, entry) in txs[1..].iter().zip(&entries) {
            let Some(entry) = entry else {
                signatures_cached = false;
                continue;
            };
            // Restrict speculative execution to an ordinary one-signature script with bounded cost.
            if !Self::can_prevalidate(tx, entry) {
                signatures_cached = false;
                continue;
            }
            if let Some(context) = validation {
                let accessor = SeqCommitAccessor::new(
                    context.selected_parent,
                    &self.reachability_service,
                    &self.headers_store,
                    self.finality_depth,
                );
                let tx = SingleInput(tx, entry);
                match self.transaction_validator.validate_populated_transaction_with_mass(
                    &tx,
                    context.pov_daa_score,
                    context.block_daa_score,
                    if scripts_checked { TxValidationFlags::SkipScriptChecks } else { TxValidationFlags::Full },
                    None,
                    Some(&accessor),
                ) {
                    Ok((fee, storage_mass)) => inputs_and_fees.push(VerifiedInput { entry: entry.clone(), fee, storage_mass }),
                    Err(_) => signatures_cached = false,
                }
            } else {
                signatures_cached &=
                    scripts_checked || (cpu_preverification && self.transaction_validator.preverify_p2pk_signature(tx, entry));
            }
        }
        let verified = validation.filter(|_| inputs_and_fees.len() == txs.len() - 1).map(|context| VerifiedBlock {
            transactions: txs.clone(),
            context,
            inputs_and_fees,
        });
        let delta = daa_score.and_then(|daa_score| {
            let inputs: Vec<_> = entries.into_iter().collect::<Option<_>>()?;
            let mut multiset = MuHash::new();
            if body.selected {
                multiset.add_transaction(&ValidatedTransaction::new_coinbase(&txs[0]), daa_score);
            }
            for (tx, input) in txs[1..].iter().zip(&inputs) {
                multiset.add_transaction(&SingleInput(tx, input), daa_score);
            }
            Some(PreparedDelta { transactions: txs.clone(), daa_score, selected: body.selected, inputs, multiset })
        });
        PreparedBlock { signatures_cached, delta, verified }
    }

    fn lookahead_inputs(&self, chain: &[(Hash, Hash)]) -> (Arc<[LookaheadBody]>, Vec<(Hash, u64, Arc<GhostdagData>)>) {
        use kaspa_consensus_core::blockstatus::BlockStatus::StatusUTXOPendingVerification;
        const MAX_BODIES: usize = 128;
        const MAX_BYTES: usize = 4 * 1024 * 1024;

        let mut bodies = Vec::new();
        let mut chain_blocks = Vec::new();
        let mut bodies_left = MAX_BODIES;
        let mut body_bytes = 0;
        let daa_scores: SmallVec<[_; 32]> = chain.iter().map(|&(_, hash)| self.headers_store.get_daa_score(hash).unwrap()).collect();
        'chain: for (i, &(parent, block_hash)) in chain.iter().enumerate() {
            if self.statuses_store.read().get(block_hash).unwrap() != StatusUTXOPendingVerification {
                continue;
            }
            let ghostdag = self.ghostdag_store.get_data(block_hash).unwrap();
            chain_blocks.push((block_hash, daa_scores[i], ghostdag.clone()));
            // The chain block's own outputs enter the UTXO set at its child's DAA score.
            // Merge blocks' outputs enter at the current chain block's DAA score.
            let first_parent = (i == 0).then_some((parent, Some(daa_scores[i])));
            let chain_block = (block_hash, daa_scores.get(i + 1).copied());
            let merged = ghostdag.unordered_mergeset_without_selected_parent().map(|h| (h, Some(daa_scores[i])));
            for (hash, accepting_daa) in first_parent.into_iter().chain(once(chain_block)).chain(merged) {
                if bodies_left == 0 {
                    break 'chain;
                }
                bodies_left -= 1;
                let Ok(txs) = self.block_transactions_store.get(hash) else {
                    continue;
                };
                if txs.is_empty() {
                    continue;
                }
                body_bytes += txs.iter().map(Transaction::estimate_mem_bytes).sum::<usize>();
                if body_bytes > MAX_BYTES {
                    break 'chain;
                }
                let validation = (hash != parent).then(|| ValidationContext {
                    pov_daa_score: daa_scores[i],
                    block_daa_score: if hash == block_hash { daa_scores[i] } else { self.headers_store.get_daa_score(hash).unwrap() },
                    selected_parent: parent,
                });
                bodies.push(LookaheadBody {
                    hash,
                    transactions: txs,
                    accepting_daa,
                    selected: hash == parent || hash == block_hash,
                    validation,
                });
            }
        }
        (bodies.into(), chain_blocks)
    }

    /// Build the common all-accepted result using the same block order and transaction validator
    /// as ordered replay. A missing, rejected or conflicting input leaves this mergeset to replay.
    fn prepare_mergeset(
        &self,
        block_hash: Hash,
        ghostdag: Arc<GhostdagData>,
        daa_score: u64,
        blocks: &BlockHashMap<PreparedBlock>,
    ) -> Option<PreparedMergeset> {
        let mut ctx = UtxoProcessingContext::new(ghostdag.clone().into(), MuHash::new());
        let mut external_inputs = Vec::new();
        let mut bodies = Vec::new();
        for hash in ghostdag.consensus_ordered_mergeset(self.ghostdag_store.as_ref()) {
            let body = blocks.get(&hash)?;
            let delta = body.delta.as_ref()?;
            let selected = hash == ghostdag.selected_parent;
            if delta.daa_score != daa_score || delta.selected != selected {
                return None;
            }
            let txs = &delta.transactions;
            let block_daa_score = self.headers_store.get_daa_score(hash).ok()?;
            let context = ValidationContext { pov_daa_score: daa_score, block_daa_score, selected_parent: ghostdag.selected_parent };
            // The selected parent's full check used the same block DAA score. Its only
            // non-script rules depending on the POV score are coinbase maturity (u64)
            // and sequence locks (i64), both monotone over these checked ranges.
            let checked = body.verified.as_ref().filter(|v| v.context.covers(context, selected));
            let mut accepted = Vec::with_capacity(txs.len());
            let mut masses = Vec::with_capacity(txs.len() - 1);
            let mut fees = 0u64;
            if selected {
                Arc::make_mut(ctx.mergeset_diff.value_mut())
                    .add_transaction(&ValidatedTransaction::new_coinbase(&txs[0]), daa_score)
                    .ok()?;
                accepted.push(AcceptedTxEntry { transaction_id: txs[0].id(), index_within_block: 0 });
            }
            // A block reads one common view before any of its non-coinbase transactions is applied.
            for (i, (tx, entry)) in txs[1..].iter().zip(&delta.inputs).enumerate() {
                let [input] = tx.inputs.as_slice() else { return None };
                let outpoint = input.previous_outpoint;
                if !PreparedMergeset::record_input(ctx.mergeset_diff.value(), &mut external_inputs, outpoint, entry) {
                    return None;
                }
                let (fee, mass) = if let Some(checked) = checked.and_then(|verified| verified.inputs_and_fees.get(i))
                    && &checked.entry == entry
                {
                    (checked.fee, checked.storage_mass)
                } else if selected {
                    // Re-evaluate the selected parent's non-script checks at the child's POV score.
                    let accessor = SeqCommitAccessor::new(
                        ghostdag.selected_parent,
                        &self.reachability_service,
                        &self.headers_store,
                        self.finality_depth,
                    );
                    self.transaction_validator
                        .validate_populated_transaction_with_mass(
                            &SingleInput(tx, entry),
                            daa_score,
                            block_daa_score,
                            TxValidationFlags::SkipScriptChecks,
                            None,
                            Some(&accessor),
                        )
                        .ok()?
                } else {
                    return None;
                };
                fees = fees.checked_add(fee)?;
                masses.push(mass);
                accepted.push(AcceptedTxEntry { transaction_id: tx.id(), index_within_block: (i + 1) as u32 });
            }
            for (tx, entry) in txs[1..].iter().zip(&delta.inputs) {
                Arc::make_mut(ctx.mergeset_diff.value_mut()).add_transaction(&SingleInput(tx, entry), daa_score).ok()?;
            }
            ctx.multiset_hash.combine(&delta.multiset);
            let coinbase = self.coinbase_manager.deserialize_coinbase_payload(&txs[0].payload).ok()?;
            ctx.mergeset_rewards.insert(hash, BlockRewardData::new(coinbase.subsidy, fees, coinbase.miner_data.script_public_key));
            ctx.mergeset_acceptance_data.push(MergesetBlockAcceptanceData { block_hash: hash, accepted_transactions: accepted });
            bodies.push((hash, txs.clone(), masses));
        }
        let checked_coinbase = (|| {
            let block = self.block_transactions_store.get(block_hash).ok()?;
            let excluded = self.daa_excluded_store.get_mergeset_non_daa(block_hash).ok()?;
            let snapshot = block[0].clone();
            self.verify_coinbase_transaction(&snapshot, daa_score, &ghostdag, &ctx.mergeset_rewards, &excluded).ok()?;
            Some(CheckedCoinbase { block, storage_mass: snapshot.storage_mass(), excluded })
        })();
        let seq_data = self.collect_mergeset_seq_data(&ctx);
        ctx.mergeset_diff.prepare().ok()?;
        Some(PreparedMergeset {
            ghostdag,
            daa_score,
            external_inputs,
            bodies,
            diff: ctx.mergeset_diff,
            multiset: ctx.multiset_hash,
            rewards: ctx.mergeset_rewards,
            acceptance: ctx.mergeset_acceptance_data,
            seq_data,
            checked_coinbase,
        })
    }

    fn can_prevalidate(tx: &Transaction, entry: &UtxoEntry) -> bool {
        use kaspa_txscript::{opcodes::codes::OpData65, script_class::ScriptClass};
        let [input] = tx.inputs.as_slice() else {
            return false;
        };
        input.signature_script.len() == 66
            && input.signature_script[0] == OpData65
            && ScriptClass::from_script(&entry.script_public_key) == ScriptClass::PubKey
    }

    /// Calculates UTXO state and transaction acceptance data relative to the selected parent state
    pub(super) fn calculate_utxo_state<V: UtxoView + Sync>(
        &self,
        ctx: &mut UtxoProcessingContext,
        selected_parent_utxo_view: &V,
        pov_daa_score: u64,
        preverified_blocks: &BlockHashMap<PreparedBlock>,
    ) {
        let selected_parent_transactions = self.block_transactions_store.get(ctx.selected_parent()).unwrap();
        let validated_coinbase = ValidatedTransaction::new_coinbase(&selected_parent_transactions[0]);

        Arc::make_mut(ctx.mergeset_diff.value_mut()).add_transaction(&validated_coinbase, pov_daa_score).unwrap();
        let validated_coinbase_id = validated_coinbase.id();

        for (i, (merged_block, txs)) in once((ctx.selected_parent(), selected_parent_transactions))
            .chain(
                ctx.ghostdag_data
                    .consensus_ordered_mergeset_without_selected_parent(self.ghostdag_store.deref())
                    .map(|b| (b, self.block_transactions_store.get(b).unwrap())),
            )
            .enumerate()
        {
            // Create a composed UTXO view from the selected parent UTXO view + the mergeset UTXO diff
            let composed_view = selected_parent_utxo_view.compose(ctx.mergeset_diff.value().as_ref());

            // The first block in the mergeset is always the selected parent
            let is_selected_parent = i == 0;

            // No need to fully validate selected parent transactions: they were already fully validated when
            // the selected parent passed verify_expected_utxo_state, using its own DAA score for both POV and
            // block DAA score, and its selected parent as the seqcommit context.
            //
            // Here we only replay them while building the child's UTXO state. The child's POV DAA score is
            // safe for non-script checks because maturity and sequence-lock checks are monotonic. Seqcommit
            // context is not monotonic (the threshold can be crossed), but it is only used by script checks,
            // which we skip for selected-parent transactions.
            let validation_flags = if is_selected_parent { TxValidationFlags::SkipScriptChecks } else { TxValidationFlags::Full };
            let validated_transactions = if txs.len() == 1 {
                if is_selected_parent {
                    ctx.multiset_hash.add_transaction(&ValidatedTransaction::new_coinbase(&txs[0]), pov_daa_score);
                }
                SmallVec::new()
            } else {
                let (validated, inner_multiset, used_coinbase) = self.validate_transactions_with_muhash_in_parallel(
                    &txs,
                    &composed_view,
                    pov_daa_score,
                    self.headers_store.get_daa_score(merged_block).unwrap(),
                    validation_flags,
                    ctx.selected_parent(),
                    preverified_blocks.get(&merged_block),
                );
                ctx.multiset_hash.combine(&inner_multiset);
                if is_selected_parent && !used_coinbase {
                    ctx.multiset_hash.add_transaction(&ValidatedTransaction::new_coinbase(&txs[0]), pov_daa_score);
                }
                validated
            };

            let mut block_fee = 0u64;
            for (validated_tx, _) in validated_transactions.iter() {
                Arc::make_mut(ctx.mergeset_diff.value_mut()).add_transaction(validated_tx, pov_daa_score).unwrap();
                block_fee += validated_tx.calculated_fee;
            }

            ctx.mergeset_acceptance_data.push(MergesetBlockAcceptanceData {
                block_hash: merged_block,
                // For the selected parent, we prepend the coinbase tx
                accepted_transactions: is_selected_parent
                    .then_some(AcceptedTxEntry { transaction_id: validated_coinbase_id, index_within_block: 0 })
                    .into_iter()
                    .chain(
                        validated_transactions
                            .into_iter()
                            .map(|(tx, tx_idx)| AcceptedTxEntry { transaction_id: tx.id(), index_within_block: tx_idx }),
                    )
                    .collect(),
            });

            let coinbase_data = self.coinbase_manager.deserialize_coinbase_payload(&txs[0].payload).unwrap();
            ctx.mergeset_rewards.insert(
                merged_block,
                BlockRewardData::new(coinbase_data.subsidy, block_fee, coinbase_data.miner_data.script_public_key),
            );
        }
    }

    /// Verify that the current block fully respects its own UTXO view. We define a block as
    /// UTXO valid if all the following conditions hold:
    ///     1. The block header includes the expected `utxo_commitment`.
    ///     2. The block header includes the expected `accepted_id_merkle_root`.
    ///     3. The block header includes the expected `pruning_point`.
    ///     4. The block coinbase transaction rewards the mergeset blocks correctly.
    ///     5. All non-coinbase block transactions are valid against its own UTXO view.
    pub(super) fn verify_expected_utxo_state<V: UtxoView + Sync>(
        &self,
        ctx: &mut UtxoProcessingContext,
        selected_parent_utxo_view: &V,
        header: &Header,
        prepared: Option<&PreparedBlock>,
        chain_absences: &mut ChainBranchAbsences,
        commits: &ChainCommits,
    ) -> BlockProcessResult<Option<kaspa_smt_store::processor::SmtBuild>> {
        // Verify header UTXO commitment
        let expected_commitment = ctx.multiset_hash.finalize();
        if expected_commitment != header.utxo_commitment {
            return Err(BadUTXOCommitment(header.hash, header.utxo_commitment, expected_commitment));
        }
        trace!("correct commitment: {}, {}", header.hash, expected_commitment);

        // KIP-21: compute seq_commit from SMT lane processing
        let (expected_accepted_id_merkle_root, smt_build) = self.recompute_seq_commit(ctx, header, chain_absences, commits)?;
        let smt_build = Some(smt_build);

        // Verify header accepted_id_merkle_root
        if expected_accepted_id_merkle_root != header.accepted_id_merkle_root {
            return Err(BadAcceptedIDMerkleRoot(header.hash, header.accepted_id_merkle_root, expected_accepted_id_merkle_root));
        }

        let txs = self.block_transactions_store.get(header.hash).unwrap();

        // Verify coinbase transaction
        let excluded = self.daa_excluded_store.get_mergeset_non_daa(header.hash).unwrap();
        if !ctx.checked_coinbase.as_ref().is_some_and(|checked| {
            Arc::ptr_eq(&txs, &checked.block)
                && checked.storage_mass == txs[0].storage_mass()
                && Arc::ptr_eq(&excluded, &checked.excluded)
        }) {
            self.verify_coinbase_transaction(&txs[0], header.daa_score, &ctx.ghostdag_data, &ctx.mergeset_rewards, &excluded)?;
        }

        // Verify the header pruning point
        let reply = self.verify_header_pruning_point(header, ctx.ghostdag_data.to_compact(), commits)?;
        ctx.pruning_sample_from_pov = Some(reply.pruning_sample);

        // Verify the first parent is the selected parent
        //
        // Purpose: Enables seqcommit opcode verification for syncees. By enforcing this rule,
        // a node can trustlessly verify the selected chain segment below the pruning point
        // (PP) simply by walking back through first-parents, avoiding a full GHOSTDAG
        // computation over the historical DAG.
        //
        // Design Note: This is enforced as a chain-qualification rule rather than
        // header-validity. This maintains compatibility with protocols like DAGKNIGHT,
        // which may not compute selected parents for every block, while still securing
        // the pruning point (which is a qualified chain block by definition).
        let selected_parent = ctx.ghostdag_data.selected_parent;
        let first_parent = header.direct_parents()[0];
        if first_parent != selected_parent {
            return Err(WrongSelectedParentOrder(header.hash, selected_parent, first_parent));
        }

        // Final chain qualification condition: verify all transactions are valid in context.
        //
        // We verify this chain block's transactions in the same way they were built and checked by
        // build_block_template -> validate_block_template_transaction: use the block DAA score as the
        // POV DAA score, and use the selected parent as the seqcommit context. Later, calculate_utxo_state
        // relies on this check when replaying this block as a selected parent.
        let current_utxo_view = selected_parent_utxo_view.compose(ctx.mergeset_diff.value().as_ref());
        let validation_context = ValidationContext {
            pov_daa_score: header.daa_score,
            block_daa_score: header.daa_score,
            selected_parent: ctx.selected_parent(),
        };
        if let Some(verified) = prepared.and_then(|b| b.verified.as_ref())
            && verified.check_inputs(&txs, &current_utxo_view, validation_context, |_, _, _, _| {})
        {
            return Ok(smt_build);
        }
        let validated_transactions = self.validate_transactions_in_parallel(
            &txs,
            &current_utxo_view,
            header.daa_score,
            header.daa_score,
            TxValidationFlags::Full,
            ctx.selected_parent(),
            prepared,
        );
        if validated_transactions.len() < txs.len() - 1 {
            // Some non-coinbase transactions are invalid
            return Err(InvalidTransactionsInUtxoContext(txs.len() - 1 - validated_transactions.len(), txs.len() - 1));
        }

        Ok(smt_build)
    }

    fn verify_header_pruning_point(
        &self,
        header: &Header,
        ghostdag_data: CompactGhostdagData,
        commits: &ChainCommits,
    ) -> BlockProcessResult<PruningPointReply> {
        let reply =
            self.pruning_point_manager.expected_header_pruning_point_with_samples(ghostdag_data, |hash| commits.pruning_sample(hash));
        if reply.pruning_point != header.pruning_point {
            return Err(WrongHeaderPruningPoint(reply.pruning_point, header.pruning_point));
        }
        Ok(reply)
    }

    fn verify_coinbase_transaction(
        &self,
        coinbase: &Transaction,
        daa_score: u64,
        ghostdag_data: &GhostdagData,
        mergeset_rewards: &BlockHashMap<BlockRewardData>,
        mergeset_non_daa: &BlockHashSet,
    ) -> BlockProcessResult<()> {
        // Extract only miner data from the provided coinbase
        let miner_data = self.coinbase_manager.deserialize_coinbase_payload(&coinbase.payload).unwrap().miner_data;
        let expected_coinbase = self
            .coinbase_manager
            .expected_coinbase_transaction(daa_score, miner_data, ghostdag_data, mergeset_rewards, mergeset_non_daa)
            .unwrap()
            .tx;
        if hashing::tx::hash(coinbase) != hashing::tx::hash(&expected_coinbase) { Err(BadCoinbaseTransaction) } else { Ok(()) }
    }

    /// Validate a block's independent non-coinbase transactions, retaining their original order and indices.
    pub(super) fn validate_transactions_in_parallel<'a, V: UtxoView + Sync>(
        &self,
        txs: &'a [Transaction],
        utxo_view: &V,
        pov_daa_score: u64,
        block_daa_score: u64,
        flags: TxValidationFlags,
        selected_parent: Hash,
        prepared: Option<&PreparedBlock>,
    ) -> Vec<(ValidatedTransaction<'a>, u32)> {
        if let Some(verified) = prepared.and_then(|block| block.verified.as_ref())
            && flags == TxValidationFlags::Full
            && let Some(validated) =
                verified.replay(txs, utxo_view, ValidationContext { pov_daa_score, block_daa_score, selected_parent })
        {
            return validated;
        }
        let signatures_cached = prepared.is_some_and(|block| block.signatures_cached);
        let validate = |(i, tx): (usize, &'a Transaction)| {
            self.validate_transaction_in_utxo_context(tx, utxo_view, pov_daa_score, block_daa_score, flags, selected_parent)
                .ok()
                .map(|validated| (validated, i as u32))
        };
        if Self::validate_inline(txs, flags, signatures_cached) {
            txs.iter().enumerate().skip(1).filter_map(validate).collect()
        } else {
            self.thread_pool.install(|| txs.par_iter().enumerate().skip(1).filter_map(validate).collect())
        }
    }

    /// Accumulate accepted transactions directly into a MuHash per worker.
    fn validate_transactions_with_muhash_in_parallel<'a, V: UtxoView + Sync>(
        &self,
        txs: &'a [Transaction],
        utxo_view: &V,
        pov_daa_score: u64,
        block_daa_score: u64,
        flags: TxValidationFlags,
        selected_parent: Hash,
        prepared: Option<&PreparedBlock>,
    ) -> (SmallVec<[(ValidatedTransaction<'a>, u32); 2]>, MuHash, bool) {
        let signatures_cached = prepared.is_some_and(|block| block.signatures_cached);
        if let Some(delta) = prepared.and_then(|block| block.delta.as_ref()) {
            let accepted = self.validate_transactions_in_parallel(
                txs,
                utxo_view,
                pov_daa_score,
                block_daa_score,
                flags,
                selected_parent,
                prepared,
            );
            let used = delta.selected == (flags == TxValidationFlags::SkipScriptChecks) && delta.matches(pov_daa_score, &accepted);
            let multiset = if used {
                delta.multiset.clone()
            } else {
                let mut multiset = MuHash::new();
                for (tx, _) in &accepted {
                    multiset.add_transaction(tx, pov_daa_score);
                }
                multiset
            };
            return (SmallVec::from_vec(accepted), multiset, used && delta.selected);
        }

        let empty = || (SmallVec::new(), MuHash::new());
        let accumulate = |(mut accepted, mut multiset): (SmallVec<[_; 2]>, MuHash), (i, tx): (usize, &'a Transaction)| {
            if let Ok(validated) =
                self.validate_transaction_in_utxo_context(tx, utxo_view, pov_daa_score, block_daa_score, flags, selected_parent)
            {
                multiset.add_transaction(&validated, pov_daa_score);
                accepted.push((validated, i as u32));
            }
            (accepted, multiset)
        };

        if Self::validate_inline(txs, flags, signatures_cached) {
            let (accepted, multiset) = txs.iter().enumerate().skip(1).fold(empty(), accumulate);
            return (accepted, multiset, false);
        }

        let (accepted, multiset) = self.thread_pool.install(|| {
            txs.par_iter()
                .enumerate()
                .skip(1)
                .fold(empty, accumulate)
                .reduce_with(|(mut accepted, mut multiset), (mut other, other_multiset)| {
                    accepted.append(&mut other);
                    multiset.combine(&other_multiset);
                    (accepted, multiset)
                })
                .unwrap_or_else(empty)
        });
        (accepted, multiset, false)
    }

    fn validate_inline(txs: &[Transaction], flags: TxValidationFlags, signatures_cached: bool) -> bool {
        // Replaying a short selected-parent batch skips scripts. For full validation, keep both
        // concurrent signatures and multi-input script evaluation on the configured worker pool.
        txs.len() <= 1
            || ((signatures_cached || flags == TxValidationFlags::SkipScriptChecks) && txs.len() <= 17)
            || (txs.len() == 2 && txs[1].inputs.len() <= 1)
    }

    /// Attempts to populate the transaction with UTXO entries and performs all utxo-related tx validations
    pub(super) fn validate_transaction_in_utxo_context<'a>(
        &self,
        transaction: &'a Transaction,
        utxo_view: &impl UtxoView,
        pov_daa_score: u64,
        block_daa_score: u64,
        flags: TxValidationFlags,
        selected_parent: Hash,
    ) -> TxResult<ValidatedTransaction<'a>> {
        let mut entries = Vec::with_capacity(transaction.inputs.len());
        for input in transaction.inputs.iter() {
            if let Some(entry) = utxo_view.get(&input.previous_outpoint) {
                entries.push(entry);
            } else {
                // Missing at least one input. For perf considerations, we report once a single miss is detected and avoid collecting all possible misses.
                return Err(TxRuleError::MissingTxOutpoints);
            }
        }

        let populated_tx = PopulatedTransaction::new(transaction, entries);

        let seq_commit_accessor =
            SeqCommitAccessor::new(selected_parent, &self.reachability_service, &self.headers_store, self.finality_depth);
        let res = self.transaction_validator.validate_populated_transaction_and_get_fee(
            &populated_tx,
            pov_daa_score,
            block_daa_score,
            flags,
            None,
            Some(&seq_commit_accessor),
        );
        match res {
            Ok(calculated_fee) => Ok(ValidatedTransaction::new(populated_tx, calculated_fee)),
            Err(tx_rule_error) => {
                // TODO (relaxed): aggregate by error types and log through the monitor (in order to not flood the logs)
                info!("Rejecting transaction {} due to transaction rule error: {}", transaction.id(), tx_rule_error);
                Err(tx_rule_error)
            }
        }
    }

    /// Populates the mempool transaction with maximally found UTXO entry data
    pub(crate) fn populate_mempool_transaction_in_utxo_context(
        &self,
        mutable_tx: &mut MutableTransaction,
        utxo_view: &impl UtxoView,
    ) -> TxResult<()> {
        let mut has_missing_outpoints = false;
        for i in 0..mutable_tx.tx.inputs.len() {
            if mutable_tx.entries[i].is_some() {
                // We prefer a previously populated entry if such exists
                continue;
            }
            if let Some(entry) = utxo_view.get(&mutable_tx.tx.inputs[i].previous_outpoint) {
                mutable_tx.entries[i] = Some(entry);
            } else {
                // We attempt to fill as much as possible UTXO entries, hence we do not break in this case but rather continue looping
                has_missing_outpoints = true;
            }
        }
        if has_missing_outpoints {
            return Err(TxRuleError::MissingTxOutpoints);
        }
        Ok(())
    }

    /// Populates the mempool transaction with maximally found UTXO entry data and proceeds to validation if all found
    pub(super) fn validate_mempool_transaction_in_utxo_context(
        &self,
        mutable_tx: &mut MutableTransaction,
        utxo_view: &impl UtxoView,
        pov_daa_score: u64,
        args: &TransactionValidationArgs,
        selected_parent: Hash,
    ) -> TxResult<()> {
        self.populate_mempool_transaction_in_utxo_context(mutable_tx, utxo_view)?;

        // Calc the contextual storage mass
        let contextual_mass = self
            .transaction_validator
            .mass_calculator
            .calc_contextual_masses(&mutable_tx.as_verifiable())
            .ok_or(TxRuleError::MassIncomputable)?;

        // Set the inner mass field
        mutable_tx.tx.set_storage_mass(contextual_mass.storage_mass);

        // At this point we know all UTXO entries are populated, so we can safely pass the tx as verifiable
        let mass_and_feerate_threshold = args.feerate_threshold.map(|threshold| {
            let mass = kaspa_consensus_core::mass::Mass::new(mutable_tx.calculated_non_contextual_masses.unwrap(), contextual_mass);
            (mass.normalized_max(&self.mempool_mass_cofactors), threshold)
        });

        let seq_commit_accessor =
            SeqCommitAccessor::new(selected_parent, &self.reachability_service, &self.headers_store, self.finality_depth);

        let calculated_fee = self.transaction_validator.validate_populated_transaction_and_get_fee(
            &mutable_tx.as_verifiable(),
            pov_daa_score,
            pov_daa_score,
            TxValidationFlags::SkipMassCheck, // we can skip the mass check since we just set it
            mass_and_feerate_threshold,
            Some(&seq_commit_accessor),
        )?;
        mutable_tx.calculated_fee = Some(calculated_fee);
        Ok(())
    }

    // =========================================================================
    // KIP-21: Sequencing commitment — shared helpers
    // =========================================================================

    /// Collect per-lane activity leaves and miner payload leaves from the mergeset.
    pub(super) fn collect_mergeset_seq_data(&self, ctx: &UtxoProcessingContext) -> MergesetSeqData {
        use kaspa_seq_commit::hashing::{activity_leaf, miner_payload_leaf};
        use kaspa_seq_commit::types::MinerPayloadLeafInput;

        let mut lane_activities: std::collections::BTreeMap<[u8; 20], Vec<Hash>> = std::collections::BTreeMap::new();
        let mut miner_payload_leaves = Vec::new();
        let mut global_merge_idx: u32 = 0;

        for block_acceptance in ctx.mergeset_acceptance_data.iter() {
            let merged_block = block_acceptance.block_hash;
            let merged_header = self.headers_store.get_header(merged_block).unwrap();
            let block_txs = self.block_transactions_store.get(merged_block).unwrap();

            let coinbase_payload = &block_txs[0].payload;
            let mpl = miner_payload_leaf(MinerPayloadLeafInput {
                block_hash: &merged_block,
                blue_work_be_bytes: &merged_header.blue_work.to_be_bytes(),
                payload: coinbase_payload,
            });
            miner_payload_leaves.push(mpl);

            for accepted_tx in block_acceptance.accepted_transactions.iter() {
                let tx = &block_txs[accepted_tx.index_within_block as usize];
                let lane_id: [u8; 20] = *tx.subnetwork_id.as_bytes();
                let al = activity_leaf(&accepted_tx.transaction_id, tx.version, global_merge_idx);
                lane_activities.entry(lane_id).or_default().push(al);
                global_merge_idx += 1;
            }
        }

        use kaspa_seq_commit::hashing::{activity_digest_lane, lane_key, miner_payload_root};
        let lane_digests =
            lane_activities.into_iter().map(|(id, leaves)| (lane_key(&id), activity_digest_lane(leaves.into_iter()))).collect();
        MergesetSeqData { lane_digests, miner_payload_root: miner_payload_root(miner_payload_leaves.into_iter()) }
    }

    /// Resolve lane activities into concrete lane updates: look up existing tips
    /// from DB at the current block's POV, compute new tips via `lane_tip_next`.
    pub(super) fn resolve_lane_updates(
        &self,
        data: &MergesetSeqData,
        context_hash: &Hash,
        current_blue_score: u64,
        parent_blue_score: u64,
        selected_parent: Hash,
        parent_seq_commit: Hash,
        commits: &ChainCommits,
    ) -> Vec<ResolvedLaneUpdate> {
        use kaspa_seq_commit::hashing::lane_tip_next;
        use kaspa_seq_commit::types::LaneTipInput;
        let mut updates = Vec::with_capacity(data.lane_digests.len());
        let bounds = SeqCommitBounds::new(parent_blue_score, current_blue_score, self.finality_depth);
        let read_bounds = bounds.selected_parent_read_bounds(); // -> [current - F, parent]

        for &(lk, ad) in &data.lane_digests {
            // Look up an existing canonical lane tip in [current - F, parent]:
            // the current block supplies the lower cutoff, while target=parent filters
            // anticone entries at (parent, current] at the seek level.
            let existing = commits.lane_version(&lk, read_bounds).or_else(|| {
                self.smt_stores.get_lane(lk, read_bounds, |bh| self.is_smt_canonical(bh, selected_parent)).map(|v| *v.data())
            });
            // A lane at the window boundary (bs = current - F - 1) is invisible here
            // even though it was active in the parent's window. This is correct: from
            // the current block's POV the lane expired, so a re-touch is a re-activation
            // anchored on parent_seq_commit. The matching expire in `expire_stale_lanes`
            // and this is_new=true cancel in the active_lanes_count arithmetic.
            let is_new = existing.is_none();
            let parent_ref = existing.unwrap_or(parent_seq_commit);

            let new_tip = lane_tip_next(&LaneTipInput { parent_ref: &parent_ref, lane_key: &lk, activity_digest: &ad, context_hash });

            updates.push(ResolvedLaneUpdate { lane_key: lk, new_tip, is_new });
        }

        updates
    }

    /// Build the SMT from lane updates + expirations, compute the final seq_commit hash.
    ///
    /// Works with an immutable view of DB state. Returns the commit hash and an `SmtBuild`
    /// containing the diff (updated branches, lane versions, score index) for later persistence.
    ///
    /// `inactivity_shortcut` is folded into `activity_root` next to the active-lanes root.
    pub(super) fn build_seq_commit(
        &self,
        parent: &ParentBlockSeqState,
        context_hash: Hash,
        current_blue_score: u64,
        lane_updates: &[ResolvedLaneUpdate],
        payload_root: Hash,
        selected_parent: Hash,
        inactivity_shortcut_block: Hash,
        inactivity_shortcut: Hash,
        commits: &ChainCommits,
        chain: Option<(Hash, &mut ChainBranchAbsences)>,
    ) -> (Hash, kaspa_smt_store::processor::SmtBuild) {
        use kaspa_seq_commit::hashing::{activity_root_hash, seq_commit, seq_state_root};
        use kaspa_seq_commit::types::{SeqCommitInput, SeqState};
        use kaspa_smt_store::processor::SmtProcessor;

        let bounds = SeqCommitBounds::new(parent.blue_score, current_blue_score, self.finality_depth);
        // 1. Create processor starting from the parent's lanes root
        let mut proc =
            SmtProcessor::new(&self.smt_stores, current_blue_score, bounds.selected_parent_read_bounds(), parent.lanes_root);

        // 2. Expire stale lanes (scans [parent-F, current-F) for lanes with no newer version)
        let expired_count = self.expire_stale_lanes(&mut proc, bounds, commits, selected_parent);

        // 3. Apply lane updates.
        // A lane at the boundary (bs = current-F-1) gets both expired (step 2) and re-added
        // here as is_new=true. This is not wasteful: BlockLaneChanges uses a BTreeMap keyed
        // by lane_key, so update_lane overwrites the expire_lane entry: the walk sees only
        // the final leaf. The two count operations cancel: expired+1, new+1 net zero.
        let mut new_lane_count = 0;
        for lu in lane_updates {
            if lu.is_new {
                new_lane_count += 1;
            }
            proc.update_lane(lu.lane_key, lu.new_tip);
        }

        // 4. Build SMT (skips entirely when no pending leaves: no expirations, no touches)
        let canonical = |bh| self.is_smt_canonical(bh, selected_parent);
        let mut build = match chain {
            Some((hash, cache)) => proc.build_for_chain(
                selected_parent,
                hash,
                cache,
                |key| commits.branch_version(key, bounds.selected_parent_read_bounds()),
                canonical,
            ),
            None => proc.build(canonical),
        }
        .unwrap();

        // 5. Compute final hash: activity_root -> state_root -> seq_commit.
        let pd = kaspa_seq_commit::hashing::payload_and_context_digest(&context_hash, &payload_root);
        let activity_root = activity_root_hash(&inactivity_shortcut, &build.root);
        let state_root = seq_state_root(&SeqState { activity_root: &activity_root, payload_and_ctx_digest: &pd });
        let commit = seq_commit(&SeqCommitInput { parent_seq_commit: &parent.seq_commit, state_root: &state_root });

        // 6. Store metadata on the build for persistence
        build.payload_and_ctx_digest = pd;
        build.active_lanes_count = parent.active_lanes_count + new_lane_count - expired_count;
        build.inactivity_shortcut_block = inactivity_shortcut_block;

        (commit, build)
    }

    /// KIP-21: Recompute the seq_commit for a chain block from its mergeset acceptance
    /// data and SMT state. The caller compares the result against the header to verify
    /// correctness. Returns the SmtBuild to flush so subsequent blocks can read updated state.
    fn recompute_seq_commit(
        &self,
        ctx: &mut UtxoProcessingContext,
        header: &Header,
        chain_absences: &mut ChainBranchAbsences,
        commits: &ChainCommits,
    ) -> BlockProcessResult<(Hash, kaspa_smt_store::processor::SmtBuild)> {
        use kaspa_seq_commit::hashing::mergeset_context_hash;
        use kaspa_seq_commit::types::MergesetContext;

        let selected_parent = ctx.selected_parent();
        let parent_header = self.headers_store.get_header(selected_parent).unwrap();
        let current_blue_score = ctx.ghostdag_data.blue_score;

        let inactivity_shortcut_block = self
            .compute_shortcut_with_parent(&ctx.ghostdag_data, commits.smt(selected_parent).map(|smt| smt.inactivity_shortcut_block));
        let context_hash = mergeset_context_hash(&MergesetContext {
            timestamp: parent_header.timestamp,
            daa_score: header.daa_score,
            blue_score: current_blue_score,
        });
        let inactivity_shortcut = self.inactivity_shortcut(inactivity_shortcut_block);

        let parent_seq_commit = parent_header.accepted_id_merkle_root;
        let data = ctx.prepared_seq_data.take().unwrap_or_else(|| self.collect_mergeset_seq_data(ctx));
        let lane_updates = self.resolve_lane_updates(
            &data,
            &context_hash,
            current_blue_score,
            parent_header.blue_score,
            selected_parent,
            parent_seq_commit,
            commits,
        );
        let (parent_lanes_root, parent_active_lanes) = commits
            .smt(selected_parent)
            .map(|s| (s.root, s.active_lanes_count))
            .unwrap_or_else(|| self.get_parent_lanes_root_and_count(selected_parent, parent_header.blue_score));
        let parent_state = ParentBlockSeqState {
            seq_commit: parent_seq_commit,
            blue_score: parent_header.blue_score,
            lanes_root: parent_lanes_root,
            active_lanes_count: parent_active_lanes,
        };

        let (hash, build) = self.build_seq_commit(
            &parent_state,
            context_hash,
            current_blue_score,
            &lane_updates,
            data.miner_payload_root,
            selected_parent,
            inactivity_shortcut_block,
            inactivity_shortcut,
            commits,
            Some((header.hash, chain_absences)),
        );

        Ok((hash, build))
    }
}

#[cfg(test)]
mod tests {
    use itertools::Itertools;
    use smallvec::smallvec;

    use super::*;

    #[test]
    fn replay_requires_the_same_immutable_context_or_a_monotone_selected_parent_score() {
        let block = ValidationContext { pov_daa_score: 12, block_daa_score: 12, selected_parent: Hash::from_u64_word(2) };
        let child = ValidationContext { pov_daa_score: 17, selected_parent: Hash::from_u64_word(3), ..block };
        assert!(block.covers(block, false));
        assert!(block.covers(child, true));
        assert!(!block.covers(child, false));
        assert!(!block.covers(ValidationContext { block_daa_score: 13, ..child }, true));
        assert!(!block.covers(ValidationContext { pov_daa_score: 11, ..child }, true));
        assert!(!block.covers(ValidationContext { pov_daa_score: 1 << 63, ..child }, true));
    }

    #[test]
    fn prepared_mergeset_requires_the_same_bodies_context_and_live_inputs() {
        use kaspa_consensus_core::utxo::utxo_collection::UtxoCollection;
        let g = Arc::new(GhostdagData::default());
        let block = Hash::from(8);
        let txs = Arc::new(vec![Transaction::default(), Transaction::default()]);
        let outpoint = TransactionOutpoint::new(22.into(), 1);
        let entry = UtxoEntry { amount: 15, block_daa_score: 1, ..Default::default() };
        let mut delta = UtxoDiff::default();
        let mut inputs = Vec::new();
        assert!(PreparedMergeset::record_input(&delta, &mut inputs, outpoint, &entry));
        delta.add.insert(outpoint, entry.clone());
        assert!(PreparedMergeset::record_input(&delta, &mut inputs, outpoint, &entry));
        let changed = UtxoEntry { amount: 14, ..entry.clone() };
        assert!(!PreparedMergeset::record_input(&delta, &mut inputs, outpoint, &changed));
        delta.add.remove(&outpoint);
        delta.remove.insert(outpoint, entry.clone());
        assert!(!PreparedMergeset::record_input(&delta, &mut inputs, outpoint, &entry));
        assert_eq!(inputs.len(), 1);

        let prepared = PreparedMergeset {
            ghostdag: g.clone(),
            daa_score: 40,
            external_inputs: inputs,
            bodies: vec![(block, txs.clone(), vec![0])],
            diff: PreparedValue::new(Arc::new(delta)),
            multiset: MuHash::new(),
            rewards: Default::default(),
            acceptance: Default::default(),
            seq_data: MergesetSeqData { lane_digests: Default::default(), miner_payload_root: Hash::default() },
            checked_coinbase: None,
        };
        let mut view = UtxoCollection::default();
        let load = |h| (h == block).then(|| txs.clone());
        assert!(!prepared.matches(&g, 40, &view, load));
        view.insert(outpoint, entry);
        assert!(prepared.matches(&g, 40, &view, load));
        assert!(!prepared.matches(&g, 41, &view, load));
        assert!(!prepared.matches(&g.as_ref().clone(), 40, &view, load));
        assert!(!prepared.matches(&g, 40, &view, |_| Some(Arc::new(txs.as_ref().clone()))));
        txs[1].set_storage_mass(1);
        assert!(!prepared.matches(&g, 40, &view, load));
        txs[1].set_storage_mass(0);
        view.insert(outpoint, changed);
        assert!(!prepared.matches(&g, 40, &view, load));
    }

    #[test]
    fn lookahead_matches_inputs_and_validation_context() {
        use kaspa_consensus_core::{
            tx::{TransactionInput, TransactionOutpoint},
            utxo::utxo_collection::UtxoCollection,
        };
        use std::sync::Arc;

        let outpoint = TransactionOutpoint::new(123.into(), 1);
        let mut tx = Transaction::default();
        tx.inputs.push(TransactionInput::new(outpoint, vec![], 0, 0));
        let transactions = Arc::new(vec![Transaction::default(), tx]);
        let entry = UtxoEntry { amount: 100, block_daa_score: 1, ..Default::default() };
        let mut view = UtxoCollection::default();
        view.insert(outpoint, entry.clone());
        let context = ValidationContext { pov_daa_score: 11, block_daa_score: 9, selected_parent: 3.into() };
        let checked = VerifiedBlock {
            transactions: transactions.clone(),
            context,
            inputs_and_fees: vec![VerifiedInput { entry: entry.clone(), fee: 10, storage_mass: 0 }],
        };
        let delta = PreparedDelta {
            transactions: transactions.clone(),
            daa_score: 11,
            selected: false,
            inputs: vec![entry.clone()],
            multiset: MuHash::new(),
        };
        let accepted = checked.replay(&transactions, &view, context).unwrap();
        assert_eq!(accepted[0].0.calculated_fee, 10);
        assert_eq!(accepted[0].1, 1);
        assert!(delta.matches(11, &accepted));
        assert!(!delta.matches(12, &accepted));
        assert!(!delta.matches(11, &[]));
        let mut different_body_tx = transactions[1].clone();
        different_body_tx.outputs.push(kaspa_consensus_core::tx::TransactionOutput::new(20, Default::default()));
        let other_tx = ValidatedTransaction::new(PopulatedTransaction::new(&different_body_tx, vec![entry.clone()]), 10);
        assert!(!delta.matches(11, &[(other_tx, 1)]));
        for other in [
            ValidationContext { pov_daa_score: 12, ..context },
            ValidationContext { block_daa_score: 10, ..context },
            ValidationContext { selected_parent: 4.into(), ..context },
        ] {
            assert!(checked.replay(&transactions, &view, other).is_none());
        }
        assert!(checked.replay(&transactions.as_ref().clone(), &view, context).is_none());
        transactions[1].set_storage_mass(1);
        assert!(checked.replay(&transactions, &view, context).is_none());
        transactions[1].set_storage_mass(0);
        let mut changed = entry;
        changed.block_daa_score += 1;
        view.insert(outpoint, changed.clone());
        assert!(checked.replay(&transactions, &view, context).is_none());
        let mut changed_inputs = accepted;
        changed_inputs[0].0.entries[0] = changed;
        assert!(!delta.matches(11, &changed_inputs));
        view.remove(&outpoint);
        assert!(checked.replay(&transactions, &view, context).is_none());
    }

    #[test]
    fn test_rayon_reduce_retains_order() {
        // this is an independent test to replicate the behavior of
        // validate_txs_in_parallel and validate_txs_with_muhash_in_parallel
        // and assert that the order of data is retained when doing par_iter
        let data: Vec<u16> = (1..=1000).collect();

        let collected: Vec<u16> = data
            .par_iter()
            .filter_map(|a| {
                let chance: f64 = rand::random();
                if chance < 0.05 {
                    return None;
                }
                Some(*a)
            })
            .collect();

        println!("collected len: {}", collected.len());

        collected.iter().tuple_windows().for_each(|(prev, curr)| {
            // Data was originally sorted, so we check if they remain sorted after filtering
            assert!(prev < curr, "expected {} < {} if original sort was preserved", prev, curr);
        });

        let reduced: SmallVec<[u16; 2]> = data
            .par_iter()
            .fold(
                || smallvec![],
                |mut arr, a| {
                    if rand::random::<f64>() >= 0.05 {
                        arr.push(*a);
                    }
                    arr
                },
            )
            .reduce_with(|mut arr, mut other| {
                arr.append(&mut other);
                arr
            })
            .unwrap();

        println!("reduced len: {}", reduced.len());

        reduced.iter().tuple_windows().for_each(|(prev, curr)| {
            // Data was originally sorted, so we check if they remain sorted after filtering
            assert!(prev < curr, "expected {} < {} if original sort was preserved", prev, curr);
        });
    }
}
