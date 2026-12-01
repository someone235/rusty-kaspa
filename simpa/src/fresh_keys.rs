use crate::topologically_ordered_hashes;
use kaspa_consensus::{
    consensus::Consensus, model::stores::block_transactions::BlockTransactionsStoreReader, params::Params,
    processes::coinbase::CoinbaseManager,
};
use kaspa_consensus_core::tx::{ScriptPublicKey, TransactionOutpoint};
use kaspa_core::info;
use std::collections::{HashMap, HashSet};

fn p2pk(script: &ScriptPublicKey) -> Option<[u8; 32]> {
    let [0x20, key @ .., 0xac] = script.script() else { return None };
    (script.version() == 0).then(|| key.try_into().ok()).flatten()
}

/// Check the actual persisted DAG, including competing blocks, before benchmarking it.
/// A coinbase may pay a previous miner's reward address on more than one branch.
/// The new addresses and the keys used to spend outputs must each be unique.
pub(super) fn check(consensus: &Consensus, params: &Params) {
    let coinbase = CoinbaseManager::new(
        params.coinbase_payload_script_public_key_max_len,
        params.max_coinbase_payload_len,
        params.deflationary_phase_daa_score,
        params.pre_deflationary_phase_base_subsidy,
        params.bps_history(),
    );
    let mut destinations = HashSet::new();
    let mut outputs = HashMap::new();
    let mut inputs = Vec::new();
    let hashes = topologically_ordered_hashes(consensus, params.genesis.hash, false);
    for &hash in &hashes {
        for tx in consensus.block_transactions_store.get(hash).unwrap().iter() {
            if tx.is_coinbase() {
                let data = coinbase.deserialize_coinbase_payload(&tx.payload).unwrap();
                let key = p2pk(&data.miner_data.script_public_key).expect("expected a P2PK miner reward address");
                assert!(destinations.insert(key), "miner reward address reused in block {hash}");
            } else {
                for input in &tx.inputs {
                    // Simpa's P2PK spend pushes one 64-byte Schnorr signature and its hash type.
                    let script = &input.signature_script;
                    assert!(script.len() == 66 && script[0] == 65, "missing P2PK signature in transaction {}", tx.id());
                    inputs.push(input.previous_outpoint);
                }
            }
            for (i, output) in tx.outputs.iter().enumerate() {
                let key = p2pk(&output.script_public_key);
                if !tx.is_coinbase() {
                    assert!(
                        destinations.insert(key.expect("expected a P2PK output")),
                        "reused output address in transaction {}",
                        tx.id()
                    );
                }
                if let Some(key) = key {
                    outputs.insert(TransactionOutpoint::new(tx.id(), i as u32), key);
                }
            }
        }
    }
    let mut signers = HashSet::new();
    for outpoint in &inputs {
        let key = outputs.get(outpoint).expect("missing P2PK output for input");
        assert!(signers.insert(*key), "signing key reused for input {outpoint}");
    }
    info!(
        "Fresh-key check: {} blocks, {} distinct reward and ordinary output addresses, {} signed inputs, {} distinct signing keys",
        hashes.len(),
        destinations.len(),
        inputs.len(),
        signers.len()
    );
}
