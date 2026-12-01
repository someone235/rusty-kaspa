mod initial_rows;
pub mod post_pow_validation;
mod pre_ghostdag_validation;
mod pre_pow_validation;
mod processor;
pub use processor::*;

struct HeaderPow {
    block_level: kaspa_consensus_core::BlockLevel,
    meets_target: bool,
}
