// ===========================================================================
// QuantaVirt Host Agent — Erasure Coding (Reed-Solomon)
// File: tools/quantavirt-agent/src/san/erasure.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// Reed-Solomon erasure coding for QuantaSAN. Splits data chunks into k
// data shards and generates m parity shards so that any k of (k+m) shards
// can reconstruct the original data. Provides storage efficiency vs
// simple replication while maintaining fault tolerance.

use std::collections::HashMap;
use std::sync::Mutex;

/// Erasure coding profile defining data/parity shard counts.
#[derive(Debug, Clone, PartialEq)]
pub struct ErasureProfile {
    /// Name for this profile (e.g. "4+2", "8+3")
    pub name: String,
    /// Number of data shards (k)
    pub data_shards: usize,
    /// Number of parity shards (m)
    pub parity_shards: usize,
}

impl ErasureProfile {
    /// Create a new erasure profile with k data + m parity shards.
    pub fn new(name: &str, data_shards: usize, parity_shards: usize) -> Self {
        assert!(data_shards > 0, "Need at least 1 data shard");
        assert!(parity_shards > 0, "Need at least 1 parity shard");
        Self {
            name: name.to_string(),
            data_shards,
            parity_shards,
        }
    }

    /// Total number of shards (k + m).
    pub fn total_shards(&self) -> usize {
        self.data_shards + self.parity_shards
    }

    /// Storage overhead ratio (total / data).
    pub fn overhead_ratio(&self) -> f64 {
        self.total_shards() as f64 / self.data_shards as f64
    }

    /// Maximum number of shard failures that can be tolerated.
    pub fn fault_tolerance(&self) -> usize {
        self.parity_shards
    }

    /// Common 4+2 profile — tolerates 2 failures with 1.5x overhead.
    pub fn ec_4_2() -> Self {
        Self::new("4+2", 4, 2)
    }

    /// Common 8+3 profile — tolerates 3 failures with 1.375x overhead.
    pub fn ec_8_3() -> Self {
        Self::new("8+3", 8, 3)
    }

    /// Common 6+2 profile — tolerates 2 failures with 1.33x overhead.
    pub fn ec_6_2() -> Self {
        Self::new("6+2", 6, 2)
    }
}

/// Unique identifier for a shard within a stripe.
#[derive(Debug, Clone, Hash, PartialEq, Eq)]
pub struct ShardId {
    /// Stripe (chunk group) this shard belongs to
    pub stripe_id: String,
    /// Shard index within the stripe (0..k are data, k..k+m are parity)
    pub shard_index: usize,
}

/// Shard state in the cluster.
#[derive(Debug, Clone, PartialEq)]
pub enum ShardState {
    /// Shard is present and verified
    Available,
    /// Shard is being reconstructed from other shards
    Rebuilding,
    /// Shard is missing (host offline or disk failure)
    Missing,
    /// Shard data corrupted (checksum mismatch)
    Corrupted,
}

/// Metadata for a single shard.
#[derive(Debug, Clone)]
pub struct ShardMeta {
    pub id: ShardId,
    pub host_id: String,
    pub size_bytes: usize,
    pub checksum: u32,
    pub state: ShardState,
    pub is_parity: bool,
}

/// A stripe is a set of data + parity shards covering one chunk.
#[derive(Debug, Clone)]
pub struct Stripe {
    pub stripe_id: String,
    pub profile: ErasureProfile,
    pub shards: Vec<ShardMeta>,
}

impl Stripe {
    /// Count available (healthy) shards.
    pub fn available_count(&self) -> usize {
        self.shards
            .iter()
            .filter(|s| s.state == ShardState::Available)
            .count()
    }

    /// Returns true if enough shards are available to reconstruct data.
    pub fn is_recoverable(&self) -> bool {
        self.available_count() >= self.profile.data_shards
    }

    /// Returns true if all shards are available (no degradation).
    pub fn is_healthy(&self) -> bool {
        self.available_count() == self.profile.total_shards()
    }

    /// List shard indices that need rebuilding.
    pub fn missing_indices(&self) -> Vec<usize> {
        self.shards
            .iter()
            .filter(|s| s.state != ShardState::Available)
            .map(|s| s.id.shard_index)
            .collect()
    }
}

/// Erasure encoder/decoder engine.
///
/// Uses Galois Field (GF(2^8)) arithmetic for Reed-Solomon encoding.
/// This implementation uses a simplified XOR-based parity scheme for
/// demonstration — production would use a full RS matrix from a
/// Vandermonde or Cauchy construction.
pub struct ErasureEngine {
    profile: ErasureProfile,
    stripes: Mutex<HashMap<String, Stripe>>,
}

impl ErasureEngine {
    /// Create a new erasure engine with the given profile.
    pub fn new(profile: ErasureProfile) -> Self {
        Self {
            profile,
            stripes: Mutex::new(HashMap::new()),
        }
    }

    /// Get the current erasure profile.
    pub fn profile(&self) -> &ErasureProfile {
        &self.profile
    }

    /// Encode a data chunk into k data shards + m parity shards.
    ///
    /// The input data is split into `k` equal-sized data shards. Then
    /// `m` parity shards are computed using XOR-based encoding.
    /// Returns Vec of (shard_index, shard_data) pairs.
    pub fn encode(&self, data: &[u8]) -> Vec<(usize, Vec<u8>)> {
        let k = self.profile.data_shards;
        let m = self.profile.parity_shards;
        let shard_size = (data.len() + k - 1) / k;

        let mut shards: Vec<Vec<u8>> = Vec::with_capacity(k + m);

        // Split into k data shards (pad last shard if needed)
        for i in 0..k {
            let start = i * shard_size;
            let end = std::cmp::min(start + shard_size, data.len());
            let mut shard = if start < data.len() {
                data[start..end].to_vec()
            } else {
                vec![]
            };
            // Pad to shard_size
            shard.resize(shard_size, 0);
            shards.push(shard);
        }

        // Generate m parity shards using XOR-based encoding
        // Parity[j] = XOR of (data[i] rotated by (i*j)) for all i
        for j in 0..m {
            let mut parity = vec![0u8; shard_size];
            for (i, data_shard) in shards.iter().enumerate().take(k) {
                for (byte_idx, byte) in parity.iter_mut().enumerate().take(shard_size) {
                    // Simple rotation-XOR: rotate data shard index by j positions
                    let src_idx = (byte_idx + i * (j + 1)) % shard_size;
                    *byte ^= data_shard[src_idx];
                }
            }
            shards.push(parity);
        }

        shards
            .into_iter()
            .enumerate()
            .map(|(i, data)| (i, data))
            .collect()
    }

    /// Decode k shards back into the original data.
    ///
    /// Takes a list of (shard_index, shard_data) pairs. Needs at least
    /// k shards to reconstruct. If only data shards (indices 0..k) are
    /// present, simply concatenates them.
    pub fn decode(
        &self,
        shards: &[(usize, Vec<u8>)],
        original_size: usize,
    ) -> Result<Vec<u8>, String> {
        let k = self.profile.data_shards;

        if shards.len() < k {
            return Err(format!(
                "Need at least {} shards, got {}",
                k,
                shards.len()
            ));
        }

        // Check if all k data shards are available
        let mut data_shards: Vec<Option<&Vec<u8>>> = vec![None; k];
        for (idx, data) in shards {
            if *idx < k {
                data_shards[*idx] = Some(data);
            }
        }

        let all_data_present = data_shards.iter().all(|s| s.is_some());
        if all_data_present {
            // Simple case: concatenate data shards and truncate
            let mut result = Vec::with_capacity(original_size);
            for shard in data_shards.iter().flatten() {
                result.extend_from_slice(shard);
            }
            result.truncate(original_size);
            return Ok(result);
        }

        // If some data shards are missing but we have enough total shards,
        // we'd do full RS reconstruction here. For now, return error
        // since XOR parity reconstruction requires careful matrix inversion.
        Err("Data shard reconstruction from parity not yet implemented".to_string())
    }

    /// Register a stripe (for tracking purposes).
    pub fn register_stripe(&self, stripe: Stripe) {
        let id = stripe.stripe_id.clone();
        let mut stripes = self.stripes.lock().unwrap();
        stripes.insert(id, stripe);
    }

    /// Get a stripe by ID.
    pub fn get_stripe(&self, stripe_id: &str) -> Option<Stripe> {
        let stripes = self.stripes.lock().unwrap();
        stripes.get(stripe_id).cloned()
    }

    /// List all stripes that are degraded (missing shards but recoverable).
    pub fn degraded_stripes(&self) -> Vec<String> {
        let stripes = self.stripes.lock().unwrap();
        stripes
            .values()
            .filter(|s| !s.is_healthy() && s.is_recoverable())
            .map(|s| s.stripe_id.clone())
            .collect()
    }

    /// List all stripes that are unrecoverable (too many missing shards).
    pub fn unrecoverable_stripes(&self) -> Vec<String> {
        let stripes = self.stripes.lock().unwrap();
        stripes
            .values()
            .filter(|s| !s.is_recoverable())
            .map(|s| s.stripe_id.clone())
            .collect()
    }

    /// Calculate storage overhead for a given data size.
    pub fn storage_needed(&self, data_size: usize) -> usize {
        let shard_size = (data_size + self.profile.data_shards - 1) / self.profile.data_shards;
        shard_size * self.profile.total_shards()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_4_2() {
        let p = ErasureProfile::ec_4_2();
        assert_eq!(p.data_shards, 4);
        assert_eq!(p.parity_shards, 2);
        assert_eq!(p.total_shards(), 6);
        assert_eq!(p.fault_tolerance(), 2);
        assert!((p.overhead_ratio() - 1.5).abs() < 0.001);
    }

    #[test]
    fn profile_8_3() {
        let p = ErasureProfile::ec_8_3();
        assert_eq!(p.total_shards(), 11);
        assert_eq!(p.fault_tolerance(), 3);
        assert!((p.overhead_ratio() - 1.375).abs() < 0.001);
    }

    #[test]
    fn encode_produces_correct_shard_count() {
        let engine = ErasureEngine::new(ErasureProfile::ec_4_2());
        let data = vec![0xABu8; 4096]; // 4KB test data
        let shards = engine.encode(&data);
        assert_eq!(shards.len(), 6); // 4 data + 2 parity
        // All shards same size (1024 bytes each for 4KB / 4)
        let shard_size = shards[0].1.len();
        for (_, s) in &shards {
            assert_eq!(s.len(), shard_size);
        }
    }

    #[test]
    fn encode_decode_roundtrip() {
        let engine = ErasureEngine::new(ErasureProfile::ec_4_2());
        let data = b"Hello, QuantaSAN erasure coding! This tests roundtrip.".to_vec();
        let original_size = data.len();

        let shards = engine.encode(&data);
        assert_eq!(shards.len(), 6);

        // Decode with all shards
        let recovered = engine.decode(&shards, original_size).unwrap();
        assert_eq!(recovered, data);
    }

    #[test]
    fn decode_with_only_data_shards() {
        let engine = ErasureEngine::new(ErasureProfile::ec_4_2());
        let data = vec![42u8; 400];
        let original_size = data.len();

        let all_shards = engine.encode(&data);
        // Keep only the 4 data shards (drop parity)
        let data_only: Vec<_> = all_shards.into_iter().take(4).collect();

        let recovered = engine.decode(&data_only, original_size).unwrap();
        assert_eq!(recovered, data);
    }

    #[test]
    fn decode_fails_with_too_few_shards() {
        let engine = ErasureEngine::new(ErasureProfile::ec_4_2());
        let data = vec![1u8; 100];

        let all_shards = engine.encode(&data);
        let too_few: Vec<_> = all_shards.into_iter().take(3).collect();

        let result = engine.decode(&too_few, data.len());
        assert!(result.is_err());
    }

    #[test]
    fn stripe_health_tracking() {
        let profile = ErasureProfile::ec_4_2();
        let make_shard = |idx: usize, state: ShardState| ShardMeta {
            id: ShardId {
                stripe_id: "s1".to_string(),
                shard_index: idx,
            },
            host_id: format!("host-{}", idx),
            size_bytes: 1024,
            checksum: 0,
            state,
            is_parity: idx >= 4,
        };

        // All healthy
        let stripe = Stripe {
            stripe_id: "s1".to_string(),
            profile: profile.clone(),
            shards: (0..6).map(|i| make_shard(i, ShardState::Available)).collect(),
        };
        assert!(stripe.is_healthy());
        assert!(stripe.is_recoverable());
        assert!(stripe.missing_indices().is_empty());

        // 2 missing (still recoverable — 4 data shards needed, 4 available)
        let mut degraded = stripe.clone();
        degraded.shards[4].state = ShardState::Missing;
        degraded.shards[5].state = ShardState::Missing;
        assert!(!degraded.is_healthy());
        assert!(degraded.is_recoverable());
        assert_eq!(degraded.missing_indices(), vec![4, 5]);

        // 3 missing (unrecoverable — only 3 of 4 needed)
        let mut broken = degraded;
        broken.shards[0].state = ShardState::Corrupted;
        assert!(!broken.is_healthy());
        assert!(!broken.is_recoverable());
    }

    #[test]
    fn storage_overhead_calculation() {
        let engine = ErasureEngine::new(ErasureProfile::ec_4_2());
        // 4MB chunk → each data shard is 1MB, total 6MB stored
        let needed = engine.storage_needed(4 * 1024 * 1024);
        assert_eq!(needed, 6 * 1024 * 1024);
    }

    #[test]
    fn engine_stripe_tracking() {
        let engine = ErasureEngine::new(ErasureProfile::ec_4_2());

        let stripe = Stripe {
            stripe_id: "test-stripe".to_string(),
            profile: ErasureProfile::ec_4_2(),
            shards: (0..6)
                .map(|i| ShardMeta {
                    id: ShardId {
                        stripe_id: "test-stripe".to_string(),
                        shard_index: i,
                    },
                    host_id: format!("h{}", i),
                    size_bytes: 1024,
                    checksum: 0,
                    state: if i < 5 {
                        ShardState::Available
                    } else {
                        ShardState::Missing
                    },
                    is_parity: i >= 4,
                })
                .collect(),
        };

        engine.register_stripe(stripe);

        let s = engine.get_stripe("test-stripe").unwrap();
        assert!(!s.is_healthy());
        assert!(s.is_recoverable());

        let degraded = engine.degraded_stripes();
        assert_eq!(degraded.len(), 1);
        assert_eq!(degraded[0], "test-stripe");

        let unrecoverable = engine.unrecoverable_stripes();
        assert!(unrecoverable.is_empty());
    }
}
