use super::processor::{BlockBodyProcessor, BodyJob};
use crate::processes::transaction_validator::TransactionValidator;
use crossbeam_channel::Receiver;
use kaspa_consensus_core::tx::{TransactionOutpoint, UtxoEntry};
use kaspa_txscript::script_class::ScriptClass;
use kaspa_utils::mem_size::MemSizeEstimator;
use rayon::prelude::*;
use std::collections::HashMap;

// A body can reference an output first observed on a competing branch. Its script and
// amount are hints only. The VM later uses the authoritative UTXO and full cache tuple.
#[derive(Default)]
pub(super) struct RecentOutputs {
    current: HashMap<TransactionOutpoint, UtxoEntry>,
    previous: HashMap<TransactionOutpoint, UtxoEntry>,
}

impl RecentOutputs {
    pub(super) fn prepare(&mut self, processor: &BlockBodyProcessor, jobs: &[BodyJob]) -> Option<Receiver<()>> {
        const GENERATION_SIZE: usize = 16_384;
        const MAX_BYTES: usize = 12 * 1024 * 1024;

        let mut bytes = 0usize;
        let mut work = Vec::new();
        for (task, ..) in jobs {
            let block = task.block();
            if !task.is_ordinary() || block.transactions.len() > 128 {
                continue;
            }
            let mut hints = Vec::new();
            for (index, tx) in block.transactions.iter().enumerate() {
                let size = tx.estimate_mem_bytes();
                bytes = bytes.checked_add(size)?;
                if bytes > MAX_BYTES {
                    return None;
                }
                if size > 16 * 1024 {
                    continue;
                }
                if index != 0
                    && let [input] = tx.inputs.as_slice()
                    && input.signature_script.len() == 66
                    && let Some(entry) =
                        self.current.get(&input.previous_outpoint).or_else(|| self.previous.get(&input.previous_outpoint))
                {
                    hints.push((index, entry.clone()));
                }
                for (i, output) in tx.outputs.iter().enumerate() {
                    if ScriptClass::from_script(&output.script_public_key) != ScriptClass::PubKey {
                        continue;
                    }
                    if self.current.len() >= GENERATION_SIZE {
                        std::mem::swap(&mut self.previous, &mut self.current);
                        self.current.clear();
                    }
                    self.current.insert(
                        TransactionOutpoint::new(tx.id(), i as u32),
                        UtxoEntry::new(
                            output.value,
                            output.script_public_key.clone(),
                            block.header.daa_score,
                            tx.is_coinbase(),
                            output.covenant.map(|c| c.covenant_id),
                        ),
                    );
                }
            }
            if !hints.is_empty() {
                work.push((block.transactions.clone(), hints));
            }
        }
        if work.is_empty() {
            return None;
        }
        let (done, ready) = crossbeam_channel::bounded(1);
        let validator = processor.transaction_validator.clone();
        processor.thread_pool.spawn_fifo(move || {
            let checks: Vec<_> = work
                .par_iter()
                .flat_map_iter(|(txs, hints)| {
                    hints.iter().filter_map(|(index, entry)| TransactionValidator::p2pk_check(&txs[*index], entry))
                })
                .collect();
            validator.preverify_on_device(&checks);
            let _ = done.send(());
        });
        Some(ready)
    }
}
