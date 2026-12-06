use crate::error::CryptoError;

/// Argon2id cost parameters, validated against the ADR-0004 bounds on construction
///
/// A `KdfParams` value is always in bounds, so a hostile vault header can never drive
/// key derivation into an oversized allocation (Threat Model Scenario 3)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    memory_kib: u32,
    time_cost: u32,
    parallelism: u32,
}

impl KdfParams {
    /// 19 MiB
    pub const MIN_MEMORY_KIB: u32 = 19 * 1024;
    /// 2 GiB
    pub const MAX_MEMORY_KIB: u32 = 2 * 1024 * 1024;
    pub const MIN_TIME_COST: u32 = 1;
    pub const MAX_TIME_COST: u32 = 64;
    pub const MIN_PARALLELISM: u32 = 1;
    pub const MAX_PARALLELISM: u32 = 16;

    /// Validates header-supplied or calibrated costs; nothing is allocated here
    pub fn new(memory_kib: u32, time_cost: u32, parallelism: u32) -> Result<Self, CryptoError> {
        let in_bounds = (Self::MIN_MEMORY_KIB..=Self::MAX_MEMORY_KIB).contains(&memory_kib)
            && (Self::MIN_TIME_COST..=Self::MAX_TIME_COST).contains(&time_cost)
            && (Self::MIN_PARALLELISM..=Self::MAX_PARALLELISM).contains(&parallelism);
        if !in_bounds {
            return Err(CryptoError::KdfParamsFailure);
        }
        Ok(Self {
            memory_kib,
            time_cost,
            parallelism,
        })
    }

    pub fn memory_kib(&self) -> u32 {
        self.memory_kib
    }

    pub fn time_cost(&self) -> u32 {
        self.time_cost
    }

    pub fn parallelism(&self) -> u32 {
        self.parallelism
    }
}
