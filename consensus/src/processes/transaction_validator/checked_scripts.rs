use super::TransactionValidator;
use kaspa_consensus_core::{
    mass::{SCRIPT_UNITS_PER_GRAM, ScriptUnits},
    tx::{Transaction, UtxoEntry},
};
use kaspa_txscript::{SchnorrCheck, script_class::ScriptClass};
use rayon::prelude::*;
use std::{
    collections::HashMap,
    sync::{Arc, Weak},
};

// Include the body in the weight so zero-input entries cannot grow a generation.
const GENERATION_WEIGHT: usize = 16_384;

type Body = Arc<Vec<Transaction>>;
type BodyHints = (Body, Vec<(usize, UtxoEntry)>);

struct CheckedBody {
    body: Weak<Vec<Transaction>>,
    // The exact standard script template, version and key are checked at reuse. For
    // a one-input Schnorr sighash, amount is the only other UTXO field read.
    inputs: Box<[(u64, [u8; 32])]>,
    mass_per_sig_op: u64,
}

#[derive(Default)]
pub(super) struct RecentScripts {
    current: HashMap<usize, CheckedBody>,
    previous: HashMap<usize, CheckedBody>,
    inputs: usize,
}

impl TransactionValidator {
    pub(crate) fn preverify_body_scripts(&self, work: &[BodyHints]) {
        // Preserve the order of each block's hints and retain their association with their exact input.
        let groups: Vec<Vec<_>> = work
            .par_iter()
            .map(|(body, hints)| {
                hints
                    .iter()
                    .filter_map(|(idx, entry)| {
                        let check = Self::p2pk_check(body.get(*idx)?, entry)?;
                        Some((*idx, entry.amount, check))
                    })
                    .collect()
            })
            .collect();
        let checks: Vec<_> = groups.iter().flatten().map(|(_, _, check)| *check).collect();
        self.preverify_on_device(&checks);

        let checked: Vec<_> = work
            .par_iter()
            .zip(groups)
            .filter_map(|((body, _), checks)| self.checked_body(body, &checks).map(|proof| (Arc::as_ptr(body) as usize, proof)))
            .collect();
        let mut cache = self.checked_scripts.write();
        for (key, proof) in checked {
            let weight = 1 + proof.inputs.len();
            if cache.inputs + weight > GENERATION_WEIGHT {
                let previous = std::mem::take(&mut cache.current);
                cache.previous = previous;
                cache.inputs = 0;
            }
            cache.inputs += weight;
            cache.current.insert(key, proof);
        }
    }

    fn checked_body(&self, body: &Body, checks: &[(usize, u64, SchnorrCheck)]) -> Option<CheckedBody> {
        if checks.is_empty() || checks.len() + 1 != body.len() || body.len() > GENERATION_WEIGHT {
            return None;
        }
        let sigop_units = ScriptUnits(self.mass_per_sig_op.checked_mul(SCRIPT_UNITS_PER_GRAM)?);
        let mut inputs = Vec::with_capacity(checks.len());
        for (position, (idx, amount, check)) in checks.iter().enumerate() {
            if *idx != position + 1 {
                return None;
            }
            // p2pk_check has recognized the entire one-input program. Its literal pushes
            // are unmetered. A successful OP_CHECKSIG charges one sigop and pushes true.
            let limit = body[*idx].inputs[0].compute_commit.allowed_script_units();
            if !check.is_cached_standard_p2pk_success(&self.sig_cache, sigop_units, limit) {
                return None;
            }
            inputs.push((*amount, check.key));
        }
        Some(CheckedBody { body: Arc::downgrade(body), inputs: inputs.into_boxed_slice(), mass_per_sig_op: self.mass_per_sig_op })
    }

    pub(crate) fn body_scripts_checked(&self, body: &Body, entries: &[Option<UtxoEntry>]) -> bool {
        let cache = self.checked_scripts.read();
        let id = Arc::as_ptr(body) as usize;
        let Some(proof) = cache.current.get(&id).or_else(|| cache.previous.get(&id)) else {
            return false;
        };
        // Keeping a weak reference reserves the allocation address even after the body is dropped.
        std::ptr::eq(Arc::as_ptr(body), proof.body.as_ptr())
            && self.mass_per_sig_op == proof.mass_per_sig_op
            && entries.len() == proof.inputs.len()
            && entries.iter().zip(&proof.inputs).all(|(entry, (amount, key))| {
                entry.as_ref().is_some_and(|entry| {
                    *amount == entry.amount
                        && ScriptClass::from_script(&entry.script_public_key) == ScriptClass::PubKey
                        && *key == entry.script_public_key.script()[1..33]
                })
            })
    }
}
