//! Password-based key derivation with Argon2id.

use std::time::{Duration, Instant};

use argon2::{Algorithm, Argon2, Params, Version};

use super::secret::{Password, SecretKey32};
use crate::error::{Error, Result};

/// Argon2 version 0x13 (decimal 19), recorded in `vault.json`.
pub const ARGON2_VERSION: u32 = 19;

/// Argon2id cost parameters. The salt is stored separately.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

/// Accepted parameter range. The upper bounds stop a tampered `vault.json` from making us
/// allocate absurd amounts of memory (DoS); the lower bounds stop a downgrade.
#[derive(Clone, Copy, Debug)]
pub struct KdfLimits {
    pub min: KdfParams,
    pub max: KdfParams,
}

pub const PRODUCTION_LIMITS: KdfLimits = KdfLimits {
    min: KdfParams {
        m_cost_kib: 64 * 1024,
        t_cost: 3,
        p_cost: 1,
    },
    max: KdfParams {
        m_cost_kib: 4 * 1024 * 1024,
        t_cost: 20,
        p_cost: 8,
    },
};

/// Tiny parameters for tests only. Never reachable from a release build.
const TEST_LIMITS: KdfLimits = KdfLimits {
    min: KdfParams {
        m_cost_kib: 64,
        t_cost: 1,
        p_cost: 1,
    },
    max: PRODUCTION_LIMITS.max,
};

pub const TEST_PARAMS: KdfParams = KdfParams {
    m_cost_kib: 64,
    t_cost: 1,
    p_cost: 1,
};

pub const DEFAULT_PARAMS: KdfParams = KdfParams {
    m_cost_kib: 256 * 1024,
    t_cost: 3,
    p_cost: 1,
};

/// True when insecure test parameters are allowed: unit tests, the `insecure-test-mode`
/// feature (enabled only as a dev-dependency by other crates' tests), or a debug build with
/// `SECRETUM_INSECURE_TEST_MODE=1` (used by the CLI end-to-end tests).
pub fn insecure_test_mode() -> bool {
    cfg!(test)
        || (cfg!(debug_assertions) && cfg!(feature = "insecure-test-mode"))
        || (cfg!(debug_assertions)
            && std::env::var_os("SECRETUM_INSECURE_TEST_MODE").is_some_and(|v| v == "1"))
}

pub fn active_limits() -> KdfLimits {
    if insecure_test_mode() {
        TEST_LIMITS
    } else {
        PRODUCTION_LIMITS
    }
}

impl KdfParams {
    pub fn validate(&self) -> Result<()> {
        let KdfLimits { min, max } = active_limits();
        let ok = (min.m_cost_kib..=max.m_cost_kib).contains(&self.m_cost_kib)
            && (min.t_cost..=max.t_cost).contains(&self.t_cost)
            && (min.p_cost..=max.p_cost).contains(&self.p_cost)
            // Argon2 requires at least 8 KiB of memory per lane.
            && self.m_cost_kib >= 8 * self.p_cost;
        if ok {
            Ok(())
        } else {
            Err(Error::KdfParamsOutOfRange)
        }
    }

    /// Canonical encoding bound into AADs and the header MAC.
    pub fn canonical_bytes(&self, salt: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + 16 + salt.len());
        out.extend_from_slice(b"argon2id");
        out.extend_from_slice(&ARGON2_VERSION.to_le_bytes());
        out.extend_from_slice(&self.m_cost_kib.to_le_bytes());
        out.extend_from_slice(&self.t_cost.to_le_bytes());
        out.extend_from_slice(&self.p_cost.to_le_bytes());
        out.extend_from_slice(salt);
        out
    }
}

/// Derives the 32-byte master key `MK` from a password. Validates parameters *before*
/// allocating any memory.
pub fn derive_master_key(pw: &Password, salt: &[u8], params: KdfParams) -> Result<SecretKey32> {
    params.validate()?;
    let argon_params = Params::new(params.m_cost_kib, params.t_cost, params.p_cost, Some(32))
        .map_err(|_| Error::KdfParamsOutOfRange)?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let mut out = [0u8; 32];
    argon
        .hash_password_into(pw.expose().as_bytes(), salt, &mut out)
        .map_err(|_| Error::KdfParamsOutOfRange)?;
    let key = SecretKey32::from_bytes(out);
    zeroize::Zeroize::zeroize(&mut out);
    Ok(key)
}

/// Picks parameters so that one derivation takes roughly `target` on this machine.
/// Starts from [`DEFAULT_PARAMS`], lowers memory when a single pass is already too
/// slow (never below the production minimum), and raises the time cost when it is too fast.
pub fn calibrate(target: Duration) -> KdfParams {
    if insecure_test_mode() {
        return TEST_PARAMS;
    }
    let min = PRODUCTION_LIMITS.min;
    let max = PRODUCTION_LIMITS.max;
    let mut params = DEFAULT_PARAMS;
    let probe = Password::new("secretum-calibration");
    let salt = [0u8; 32];

    let measure = |p: KdfParams| {
        let start = Instant::now();
        let _ = derive_master_key(&probe, &salt, p);
        start.elapsed()
    };

    let mut elapsed = measure(params);
    while elapsed > target * 2 && params.m_cost_kib / 2 >= min.m_cost_kib {
        params.m_cost_kib /= 2;
        elapsed = measure(params);
    }
    // Time scales ~linearly with t_cost, so estimate instead of probing every step.
    if elapsed < target / 2 {
        let per_pass = elapsed.as_secs_f64() / f64::from(params.t_cost);
        let wanted = (target.as_secs_f64() * 0.75 / per_pass.max(1e-6)).round() as u32;
        params.t_cost = wanted.clamp(min.t_cost, max.t_cost);
    }
    params
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_for_same_inputs() {
        let pw = Password::new("correct horse battery staple");
        let a = derive_master_key(&pw, &[1; 32], TEST_PARAMS).unwrap();
        let b = derive_master_key(&pw, &[1; 32], TEST_PARAMS).unwrap();
        let c = derive_master_key(&pw, &[2; 32], TEST_PARAMS).unwrap();
        assert_eq!(a.expose(), b.expose());
        assert_ne!(a.expose(), c.expose());
    }

    #[test]
    fn rejects_dos_parameters_without_allocating() {
        let pw = Password::new("x");
        let huge = KdfParams {
            m_cost_kib: u32::MAX,
            t_cost: 3,
            p_cost: 1,
        };
        assert!(matches!(
            derive_master_key(&pw, &[0; 32], huge),
            Err(Error::KdfParamsOutOfRange)
        ));
        let zero_t = KdfParams {
            m_cost_kib: 64,
            t_cost: 0,
            p_cost: 1,
        };
        assert!(zero_t.validate().is_err());
    }

    #[test]
    fn production_limits_reject_test_params() {
        let min = PRODUCTION_LIMITS.min;
        assert!(TEST_PARAMS.m_cost_kib < min.m_cost_kib);
        assert!(DEFAULT_PARAMS.m_cost_kib >= min.m_cost_kib);
    }
}
