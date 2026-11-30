pub mod body_processor;
pub mod deps_manager;
pub mod header_processor;
pub mod monitor;
pub mod pruning_processor;
pub mod virtual_processor;

/// Re-export from consensus core
pub use kaspa_consensus_core::api::counters::{ProcessingCounters, ProcessingCountersSnapshot};

// Keep a short chain on its current worker, then yield it back to the pool.
pub(crate) const MAX_INLINE_BLOCKS: usize = 8;
