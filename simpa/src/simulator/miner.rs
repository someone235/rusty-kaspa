use indexmap::IndexSet;
use kaspa_consensus::consensus::Consensus;
use kaspa_consensus::model::stores::virtual_state::VirtualStateStoreReader;
use kaspa_consensus::params::Params;
use kaspa_consensus_core::api::ConsensusApi;
use kaspa_consensus_core::block::{Block, TemplateBuildMode, TemplateTransactionSelector};
use kaspa_consensus_core::coinbase::MinerData;
use kaspa_consensus_core::constants::{TX_VERSION, TX_VERSION_TOCCATA};
use kaspa_consensus_core::mass::MassCalculator;
use kaspa_consensus_core::sign::sign;
use kaspa_consensus_core::subnets::{SUBNETWORK_ID_NATIVE, SubnetworkId};
use kaspa_consensus_core::tx::{
    MutableTransaction, ScriptPublicKey, ScriptVec, Transaction, TransactionInput, TransactionOutpoint, TransactionOutput, UtxoEntry,
};
use kaspa_consensus_core::utxo::utxo_view::UtxoView;
use kaspa_core::trace;
use kaspa_utils::sim::{Environment, Process, Resumption, Suspension};
use rand::{Rng, SeedableRng, rngs::StdRng};
use rand_distr::{Distribution, Exp};
use rayon::prelude::{IntoParallelIterator, ParallelIterator};
use std::cmp::max;
use std::collections::HashMap;
use std::iter::once;
use std::sync::Arc;

pub struct LaneContext {
    pub miner_id: u64,
    pub sim_time: u64,
    pub block_index: u64,
    pub tx_index: u64,
    pub outpoint: TransactionOutpoint,
}

pub trait LaneProducer: Send {
    fn next_lane(&mut self, ctx: LaneContext) -> SubnetworkId;
}

pub struct NativeLaneProducer;

impl LaneProducer for NativeLaneProducer {
    fn next_lane(&mut self, _ctx: LaneContext) -> SubnetworkId {
        SUBNETWORK_ID_NATIVE
    }
}

pub struct MinerOptions {
    pub rng: StdRng,
    pub target_txs_per_block: u64,
    pub target_blocks: Option<u64>,
    pub long_payload: bool,
    pub lane_producer: Box<dyn LaneProducer>,
}

struct OnetimeTxSelector {
    txs: Option<Vec<Transaction>>,
}

impl OnetimeTxSelector {
    fn new(txs: Vec<Transaction>) -> Self {
        Self { txs: Some(txs) }
    }
}

impl TemplateTransactionSelector for OnetimeTxSelector {
    fn select_transactions(&mut self) -> Vec<Transaction> {
        self.txs.take().unwrap()
    }

    fn reject_selection(&mut self, _tx_id: kaspa_consensus_core::tx::TransactionId) {
        unimplemented!()
    }

    fn is_successful(&self) -> bool {
        true
    }
}

fn p2pk(key: secp256k1::XOnlyPublicKey) -> ScriptPublicKey {
    let script = once(0x20).chain(key.serialize()).chain(once(0xac)).collect::<ScriptVec>();
    ScriptPublicKey::new(0, script)
}

enum MinerWallet {
    Shared { script: ScriptPublicKey, signer: secp256k1::Keypair },
    Fresh { rng: Box<StdRng>, keys: HashMap<ScriptPublicKey, secp256k1::Keypair> },
}

impl MinerWallet {
    fn next_script(&mut self) -> ScriptPublicKey {
        match self {
            Self::Shared { script, .. } => script.clone(),
            Self::Fresh { rng, keys } => {
                let signer = secp256k1::Keypair::new(secp256k1::SECP256K1, rng.as_mut());
                let script = p2pk(signer.x_only_public_key().0);
                keys.insert(script.clone(), signer);
                script
            }
        }
    }

    fn owns(&self, script: &ScriptPublicKey) -> bool {
        match self {
            Self::Shared { script: own, .. } => own == script,
            Self::Fresh { keys, .. } => keys.contains_key(script),
        }
    }

    fn take_signer(&mut self, script: &ScriptPublicKey) -> Option<secp256k1::Keypair> {
        match self {
            Self::Shared { script: own, signer } => (own == script).then_some(*signer),
            // Competing coinbases can contain the same miner reward. Retire the
            // signing key even if a reorg or a second reward makes it spendable again.
            Self::Fresh { keys, .. } => keys.remove(script),
        }
    }
}

pub struct Miner {
    // ID
    pub(super) id: u64,

    // Consensus
    pub(super) consensus: Arc<Consensus>,
    pub(super) params: Params,

    wallet: MinerWallet,

    // UTXO data related to this miner
    possible_unspent_outpoints: IndexSet<TransactionOutpoint>,

    // Rand
    dist: Exp<f64>, // The time interval between Poisson(lambda) events distributes ~Exp(lambda)
    rng: StdRng,

    // Counters
    num_blocks: u64,
    sim_time: u64,

    // Config
    target_txs_per_block: u64,
    target_blocks: Option<u64>,
    max_cached_outpoints: usize,
    long_payload: bool,
    lane_producer: Box<dyn LaneProducer>,

    // Mass calculator
    mass_calculator: MassCalculator,
}

impl Miner {
    pub fn new(
        id: u64,
        bps: f64,
        hashrate: f64,
        sk: secp256k1::SecretKey,
        pk: secp256k1::PublicKey,
        consensus: Arc<Consensus>,
        params: &Params,
        options: MinerOptions,
    ) -> Self {
        let wallet = MinerWallet::Shared {
            script: p2pk(pk.x_only_public_key().0),
            signer: secp256k1::Keypair::from_secret_key(secp256k1::SECP256K1, &sk),
        };
        Self {
            id,
            consensus,
            params: params.clone(),
            wallet,
            possible_unspent_outpoints: IndexSet::new(),
            dist: Exp::new(bps * hashrate).unwrap(),
            rng: options.rng,
            num_blocks: 0,
            sim_time: 0,
            target_txs_per_block: options.target_txs_per_block,
            target_blocks: options.target_blocks,
            max_cached_outpoints: 10_000,
            mass_calculator: MassCalculator::new(
                params.mass_per_tx_byte,
                params.mass_per_script_pub_key_byte,
                params.storage_mass_parameter,
            ),
            long_payload: options.long_payload,
            lane_producer: options.lane_producer,
        }
    }

    pub(super) fn enable_fresh_keys(&mut self) {
        if let MinerWallet::Shared { signer, .. } = &self.wallet {
            // Keep key generation separate from sampling network and mining events.
            self.wallet = MinerWallet::Fresh { rng: Box::new(StdRng::from_seed(signer.secret_bytes())), keys: HashMap::new() };
        }
    }

    fn build_new_block(&mut self, timestamp: u64) -> Block {
        let txs = self.build_txs();
        let nonce = self.id;
        let miner_data = MinerData::new(self.wallet.next_script(), Vec::new());
        let session = self.consensus.acquire_session();
        let mut block_template = self
            .consensus
            .build_block_template(miner_data, Box::new(OnetimeTxSelector::new(txs)), TemplateBuildMode::Standard)
            .expect("simulation txs are selected in sync with virtual state and are expected to be valid");
        drop(session);
        block_template.block.header.timestamp = timestamp; // Use simulation time rather than real time
        block_template.block.header.nonce = nonce;
        block_template.block.header.finalize();
        block_template.block.to_immutable()
    }

    fn build_txs(&mut self) -> Vec<Transaction> {
        let virtual_read = self.consensus.virtual_stores.read();
        let virtual_state = virtual_read.state.get().unwrap();
        let virtual_utxo_view = &virtual_read.utxo_set;
        let multiple_outputs = self.possible_unspent_outpoints.len() < 5_000;
        let mut retired_outpoints = Vec::new();
        let mut mutable_txs = Vec::with_capacity(self.target_txs_per_block as usize);
        for &outpoint in &self.possible_unspent_outpoints {
            if mutable_txs.len() == self.target_txs_per_block as usize {
                break;
            }
            let Some(entry) = self.get_spendable_entry(virtual_utxo_view, outpoint, virtual_state.daa_score) else {
                continue;
            };
            let Some(signer) = self.wallet.take_signer(&entry.script_public_key) else {
                retired_outpoints.push(outpoint);
                continue;
            };
            let tx_index = mutable_txs.len() as u64;
            let lane = self.lane_producer.next_lane(LaneContext {
                miner_id: self.id,
                sim_time: self.sim_time,
                block_index: self.num_blocks,
                tx_index,
                outpoint,
            });
            let mut unsigned_tx = Self::create_unsigned_tx(&mut self.wallet, outpoint, entry.amount, multiple_outputs, lane);
            if self.long_payload {
                unsigned_tx.payload = vec![0; 90_000];
            }
            mutable_txs.push((MutableTransaction::with_entries(unsigned_tx, vec![entry]), signer));
        }

        let txs = mutable_txs
            .into_par_iter()
            .map(|(mutable_tx, signer)| {
                let signed_tx = sign(mutable_tx, signer);
                let mass = self.mass_calculator.calc_contextual_masses(&signed_tx.as_verifiable()).unwrap().storage_mass;
                signed_tx.tx.set_storage_mass(mass);
                let mut signed_tx = signed_tx.tx;
                signed_tx.finalize();
                signed_tx
            })
            .collect::<Vec<_>>();

        for outpoint in retired_outpoints.into_iter().chain(txs.iter().flat_map(|t| t.inputs.iter().map(|i| i.previous_outpoint))) {
            self.possible_unspent_outpoints.swap_remove(&outpoint);
        }
        txs
    }

    fn get_spendable_entry(
        &self,
        utxo_view: &impl UtxoView,
        outpoint: TransactionOutpoint,
        virtual_daa_score: u64,
    ) -> Option<UtxoEntry> {
        let entry = utxo_view.get(&outpoint)?;
        if entry.amount < 2
            || (entry.is_coinbase
                && (virtual_daa_score as i64 - entry.block_daa_score as i64) <= self.params.coinbase_maturity() as i64)
        {
            return None;
        }
        Some(entry)
    }

    fn create_unsigned_tx(
        wallet: &mut MinerWallet,
        outpoint: TransactionOutpoint,
        input_amount: u64,
        multiple_outputs: bool,
        subnetwork_id: SubnetworkId,
    ) -> Transaction {
        Transaction::new_non_finalized(
            if subnetwork_id.is_native() { TX_VERSION } else { TX_VERSION_TOCCATA },
            vec![TransactionInput::new(outpoint, vec![], 0, 0)],
            if multiple_outputs && input_amount > 4 {
                vec![
                    TransactionOutput::new(input_amount / 2, wallet.next_script()),
                    TransactionOutput::new(input_amount / 2 - 1, wallet.next_script()),
                ]
            } else {
                vec![TransactionOutput::new(input_amount - 1, wallet.next_script())]
            },
            0,
            subnetwork_id,
            0,
            vec![],
        )
    }

    pub fn mine(&mut self, env: &mut Environment<Block>) -> Suspension {
        let block = self.build_new_block(env.now());
        env.broadcast(self.id, block);
        self.sample_mining_interval()
    }

    fn sample_mining_interval(&mut self) -> Suspension {
        Suspension::Timeout(max((self.dist.sample(&mut self.rng) * 1000.0) as u64, 1))
    }

    fn process_block(&mut self, block: Block, env: &mut Environment<Block>) -> Suspension {
        for tx in block.transactions.iter() {
            for (i, output) in tx.outputs.iter().enumerate() {
                if self.wallet.owns(&output.script_public_key) {
                    if self.possible_unspent_outpoints.len() == self.max_cached_outpoints {
                        self.possible_unspent_outpoints.swap_remove_index(self.rng.gen_range(0..self.max_cached_outpoints));
                    }
                    self.possible_unspent_outpoints.insert(TransactionOutpoint::new(tx.id(), i as u32));
                }
            }
        }
        if self.report_progress(env) {
            Suspension::Halt
        } else {
            let session = self.consensus.acquire_session();
            let status = futures::executor::block_on(self.consensus.validate_and_insert_block(block).virtual_state_task).unwrap();
            assert!(status.is_utxo_valid_or_pending());
            drop(session);
            Suspension::Idle
        }
    }

    fn report_progress(&mut self, env: &mut Environment<Block>) -> bool {
        self.num_blocks += 1;
        if let Some(target_blocks) = self.target_blocks
            && self.num_blocks > target_blocks
        {
            return true; // Exit
        }
        if self.id != 0 {
            return false;
        }
        if self.num_blocks.is_multiple_of(50) || self.sim_time / 5000 != env.now() / 5000 {
            trace!("Simulation time: {}\tGenerated {} blocks", env.now() as f64 / 1000.0, self.num_blocks);
        }
        self.sim_time = env.now();
        false
    }
}

impl Process<Block> for Miner {
    fn resume(&mut self, resumption: Resumption<Block>, env: &mut Environment<Block>) -> Suspension {
        match resumption {
            Resumption::Initial => self.sample_mining_interval(),
            Resumption::Scheduled => self.mine(env),
            Resumption::Message(block) => self.process_block(block, env),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fresh_wallet_signs_with_each_outputs_own_key_only_once() {
        let mut wallet = MinerWallet::Fresh { rng: Box::new(StdRng::seed_from_u64(11)), keys: HashMap::new() };
        let reward = wallet.next_script();
        let tx = Miner::create_unsigned_tx(&mut wallet, TransactionOutpoint::EMPTY, 100, true, SUBNETWORK_ID_NATIVE);
        let first = &tx.outputs[0].script_public_key;
        let second = &tx.outputs[1].script_public_key;
        assert_ne!(first, second);
        assert_ne!(first, &reward);
        assert_ne!(second, &reward);
        for script in [second, &reward, first] {
            assert!(wallet.owns(script));
            let signer = wallet.take_signer(script).unwrap();
            assert_eq!(p2pk(signer.x_only_public_key().0), *script);
            assert!(!wallet.owns(script));
            assert!(wallet.take_signer(script).is_none());
        }
    }
}
