use super::*;
use crate::errors::{BlockProcessResult, RuleError};
use crate::model::stores::statuses::StatusesStoreReader;
use crate::processes::reachability::inquirer;
use kaspa_consensus_core::blockhash::BlockHashExtensions;
use kaspa_consensus_core::blockstatus::BlockStatus::StatusInvalid;
use kaspa_consensus_core::header::Header;
use kaspa_core::time::unix_now;
use kaspa_database::prelude::StoreResultExt;
use kaspa_pow::calc_level_from_pow;

impl HeaderProcessor {
    pub(super) fn check_header_structure_and_time(&self, header: &Header) -> BlockProcessResult<()> {
        self.check_header_version(header)?;
        self.check_block_timestamp_in_isolation(header)?;
        self.check_parents_limit(header)?;
        Self::check_parents_not_origin(header)
    }

    fn check_header_version(&self, header: &Header) -> BlockProcessResult<()> {
        let expected_version = self.block_version;
        if header.version != expected_version {
            return Err(RuleError::WrongBlockVersion(header.version, expected_version));
        }
        Ok(())
    }

    fn check_block_timestamp_in_isolation(&self, header: &Header) -> BlockProcessResult<()> {
        // Timestamp deviation tolerance is in seconds so we multiply by 1000 to get milliseconds (without BPS dependency)
        let max_block_time = unix_now() + self.timestamp_deviation_tolerance * 1000;
        if header.timestamp > max_block_time {
            return Err(RuleError::TimeTooFarIntoTheFuture(header.timestamp, max_block_time));
        }
        Ok(())
    }

    fn check_parents_limit(&self, header: &Header) -> BlockProcessResult<()> {
        if header.direct_parents().is_empty() {
            return Err(RuleError::NoParents);
        }

        let max_block_parents = self.max_block_parents as usize;
        if header.direct_parents().len() > max_block_parents {
            return Err(RuleError::TooManyParents(header.direct_parents().len(), max_block_parents));
        }

        Ok(())
    }

    fn check_parents_not_origin(header: &Header) -> BlockProcessResult<()> {
        if header.direct_parents().iter().any(|&parent| parent.is_origin()) {
            return Err(RuleError::OriginParent);
        }

        Ok(())
    }

    pub(super) fn check_parents_exist(&self, header: &Header) -> BlockProcessResult<()> {
        let mut missing_parents = Vec::new();
        for parent in header.direct_parents() {
            match self.statuses_store.read().get(*parent).optional().unwrap() {
                None => missing_parents.push(*parent),
                Some(StatusInvalid) => {
                    return Err(RuleError::InvalidParent(*parent));
                }
                Some(_) => {}
            }
        }
        if !missing_parents.is_empty() {
            return Err(RuleError::MissingParents(missing_parents));
        }
        Ok(())
    }

    pub(super) fn check_parents_incest(&self, header: &Header) -> BlockProcessResult<()> {
        if header.direct_parents().len() < 2 {
            return Ok(());
        }
        if let Some((ancestor, descendant)) =
            inquirer::find_ancestor_pair(&*self.reachability_store.read(), header.direct_parents()).unwrap()
        {
            return Err(RuleError::InvalidParentsRelation(ancestor, descendant));
        }
        Ok(())
    }

    pub(super) fn calculate_pow(&self, header: &Header) -> HeaderPow {
        let state = kaspa_pow::State::new(header);
        let (meets_target, pow) = state.check_pow(header.nonce);
        HeaderPow { block_level: calc_level_from_pow(pow, self.max_block_level), meets_target }
    }
}
