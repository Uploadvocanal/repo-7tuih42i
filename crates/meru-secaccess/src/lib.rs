//! `meru-secaccess` — universal seed-key framework.
//!
//! This crate intentionally contains **no** OEM-specific algorithm code. It
//! exposes:
//!
//! 1. [`Algorithm`] — a trait every concrete seed→key implementation
//!    satisfies.
//! 2. [`Registry`] — a lookup keyed by [`AlgorithmId`] (variant name +
//!    security level subfunction) that the runtime queries at the moment a
//!    `0x27` SecurityAccess seed arrives.
//! 3. [`SeedKeyOutcome`] / [`SecAccessError`] — value types so the rest of
//!    the workspace can react to outcomes without depending on a particular
//!    algorithm.
//!
//! Concrete algorithms live in sibling crates (`meru-secaccess-mb`,
//! `meru-secaccess-vag`, …) or in the `meru-secaccess-shim` C++ host that
//! loads OEM `seed-key.dll`s. Both are populated via `Registry::register`.
//!
//! ## Why this is here
//!
//! The sniffer needs *one* place to hand a seed and get back a key,
//! independent of how the algorithm is sourced (pure-Rust port,
//! `vediamo.dll` shim, future plugin). Centralising the API lets us record
//! the same `SeedKeyOutcome` shape into the Log-Report regardless of
//! source.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Convenience alias.
pub type Result<T> = std::result::Result<T, SecAccessError>;

/// Identifier for one algorithm in the [`Registry`]. The pair
/// `(variant, level)` is what XUS / SMR-D metadata typically encodes for
/// a given ECU.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AlgorithmId {
    /// Free-form variant name (e.g. `"MB.W223.MED40"`). Implementations are
    /// expected to lower-case for matching.
    pub variant: String,
    /// SecurityAccess request subfunction that returns the seed (always
    /// odd: 0x01, 0x03, 0x05, …). The matching key subfunction is the
    /// next-higher even number.
    pub level: u8,
}

impl AlgorithmId {
    /// Build an id for a given variant and 0x27 seed subfunction.
    #[must_use]
    pub fn new(variant: impl Into<String>, level: u8) -> Self {
        Self {
            variant: variant.into(),
            level,
        }
    }
}

/// Outcome of running a seed through an [`Algorithm`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeedKeyOutcome {
    /// The seed bytes the ECU emitted.
    pub seed: Vec<u8>,
    /// The key bytes that should be sent back.
    pub key: Vec<u8>,
    /// Algorithm id that produced this outcome.
    pub id: AlgorithmId,
}

/// Trait every concrete seed-key algorithm satisfies.
pub trait Algorithm: Send + Sync + std::fmt::Debug {
    /// Algorithm id used to look this up in the registry.
    fn id(&self) -> AlgorithmId;
    /// Transform a seed into the matching key.
    fn compute_key(&self, seed: &[u8]) -> Result<Vec<u8>>;
}

/// Errors raised by the seed-key layer.
#[derive(Debug, Error)]
pub enum SecAccessError {
    /// Algorithm requested but no implementation is registered.
    #[error("no algorithm registered for {0:?}")]
    NotRegistered(AlgorithmId),
    /// The algorithm rejected the seed (e.g. wrong length).
    #[error("algorithm rejected seed: {0}")]
    BadSeed(String),
    /// A pluggable host (OEM DLL, RPC service, …) failed.
    #[error("host error: {0}")]
    Host(String),
}

/// Registry of algorithms.
///
/// Multiple implementations may be merged from separate sources (pure-Rust
/// port, DLL host, future plugin). `register` overwrites any existing
/// entry for the same id, so later sources take precedence — caller's
/// responsibility to order registrations.
#[derive(Default)]
pub struct Registry {
    entries: HashMap<AlgorithmId, Box<dyn Algorithm>>,
}

impl std::fmt::Debug for Registry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Registry")
            .field("len", &self.entries.len())
            .finish()
    }
}

impl Registry {
    /// New empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Register an algorithm. Returns `true` if an existing entry was
    /// replaced.
    pub fn register(&mut self, alg: Box<dyn Algorithm>) -> bool {
        self.entries.insert(alg.id(), alg).is_some()
    }

    /// Look up an algorithm.
    #[must_use]
    pub fn get(&self, id: &AlgorithmId) -> Option<&dyn Algorithm> {
        self.entries.get(id).map(|b| &**b)
    }

    /// Compute a key for the given seed.
    pub fn compute(&self, id: &AlgorithmId, seed: &[u8]) -> Result<SeedKeyOutcome> {
        let alg = self
            .get(id)
            .ok_or_else(|| SecAccessError::NotRegistered(id.clone()))?;
        let key = alg.compute_key(seed)?;
        Ok(SeedKeyOutcome {
            seed: seed.to_vec(),
            key,
            id: id.clone(),
        })
    }

    /// Number of registered algorithms.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the registry is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// A bit-rotate XOR cipher — included only as a placeholder and as a
/// reference implementation for tests. It is *not* a real OEM algorithm.
#[derive(Debug)]
pub struct RotXor {
    id: AlgorithmId,
    mask: u32,
    rotate: u32,
}

impl RotXor {
    /// New instance bound to `id` and parameterised by a 32-bit XOR `mask`
    /// and a `rotate` (modulo 32).
    #[must_use]
    pub fn new(id: AlgorithmId, mask: u32, rotate: u32) -> Self {
        Self {
            id,
            mask,
            rotate: rotate % 32,
        }
    }
}

impl Algorithm for RotXor {
    fn id(&self) -> AlgorithmId {
        self.id.clone()
    }

    fn compute_key(&self, seed: &[u8]) -> Result<Vec<u8>> {
        if seed.len() != 4 {
            return Err(SecAccessError::BadSeed(format!(
                "expected 4-byte seed, got {}",
                seed.len()
            )));
        }
        let s = u32::from_be_bytes([seed[0], seed[1], seed[2], seed[3]]);
        let k = s.rotate_left(self.rotate) ^ self.mask;
        Ok(k.to_be_bytes().to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_round_trip() {
        let id = AlgorithmId::new("test", 0x01);
        let alg = RotXor::new(id.clone(), 0xDEAD_BEEF, 7);
        let mut reg = Registry::new();
        assert!(!reg.register(Box::new(alg)));
        assert_eq!(reg.len(), 1);
        let out = reg.compute(&id, &[0x12, 0x34, 0x56, 0x78]).unwrap();
        assert_eq!(out.seed, vec![0x12, 0x34, 0x56, 0x78]);
        assert_eq!(out.key.len(), 4);
    }

    #[test]
    fn unknown_algorithm_errors() {
        let reg = Registry::new();
        let err = reg
            .compute(&AlgorithmId::new("missing", 0x01), &[0; 4])
            .unwrap_err();
        match err {
            SecAccessError::NotRegistered(_) => {}
            other => panic!("unexpected error: {other}"),
        }
    }

    #[test]
    fn bad_seed_length_errors() {
        let id = AlgorithmId::new("test", 0x01);
        let alg = RotXor::new(id.clone(), 0, 0);
        let err = alg.compute_key(&[0u8; 3]).unwrap_err();
        match err {
            SecAccessError::BadSeed(_) => {}
            other => panic!("unexpected error: {other}"),
        }
    }

    #[test]
    fn replace_returns_true() {
        let id = AlgorithmId::new("test", 0x01);
        let mut reg = Registry::new();
        reg.register(Box::new(RotXor::new(id.clone(), 0, 0)));
        assert!(reg.register(Box::new(RotXor::new(id, 1, 1))));
    }
}
