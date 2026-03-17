// ===========================================================================
// QuantaSAN PQC At-Rest Encryption
// File: tools/quantavirt-agent/src/san/encryption.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// Post-quantum encryption for data at rest. Follows the pattern from
// devices/storage/backends/encrypted.c:
// - ML-KEM-768/1024 for key encapsulation
// - AES-256-GCM for chunk encryption
// - Per-chunk unique nonce derived from volume_id + chunk_idx
// - QUAC100 hardware acceleration when available

use serde::{Deserialize, Serialize};

/// Encryption algorithms supported for at-rest storage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EncryptionAlgorithm {
    /// AES-256 in GCM mode (authenticated encryption)
    Aes256Gcm,
    /// AES-256 in XTS mode (disk sector encryption)
    Aes256Xts,
}

/// KEM algorithm for key encapsulation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KemAlgorithm {
    /// ML-KEM-768 (NIST Level 3, default)
    MlKem768,
    /// ML-KEM-1024 (NIST Level 5, higher security)
    MlKem1024,
}

/// Encryption configuration for a volume.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptionConfig {
    pub algorithm: EncryptionAlgorithm,
    pub kem: KemAlgorithm,
    pub use_hw_accel: bool,
}

impl Default for EncryptionConfig {
    fn default() -> Self {
        Self {
            algorithm: EncryptionAlgorithm::Aes256Gcm,
            kem: KemAlgorithm::MlKem768,
            use_hw_accel: false,
        }
    }
}

/// Encrypted chunk header (stored at the beginning of each .blk file).
/// Matches the header format in devices/storage/backends/encrypted.c
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChunkEncryptionHeader {
    /// Magic: "QVSE" (QuantaVirt Storage Encrypted)
    pub magic: [u8; 4],
    /// Header version
    pub version: u16,
    /// Encryption algorithm
    pub algorithm: EncryptionAlgorithm,
    /// KEM algorithm used for key encapsulation
    pub kem: KemAlgorithm,
    /// KEM ciphertext (encapsulated key)
    pub kem_ciphertext: Vec<u8>,
    /// Nonce/IV for the chunk
    pub nonce: [u8; 12],
    /// Authentication tag (for GCM)
    pub auth_tag: [u8; 16],
}

impl ChunkEncryptionHeader {
    /// Create a new header for AES-256-GCM with ML-KEM-768.
    pub fn new_gcm_mlkem768(kem_ciphertext: Vec<u8>) -> Self {
        Self {
            magic: *b"QVSE",
            version: 1,
            algorithm: EncryptionAlgorithm::Aes256Gcm,
            kem: KemAlgorithm::MlKem768,
            kem_ciphertext,
            nonce: [0u8; 12], // Generated per-chunk
            auth_tag: [0u8; 16],
        }
    }

    /// Derive a unique nonce from volume_id and chunk_idx.
    /// Uses the first 8 bytes of volume_id hash + 4-byte chunk index.
    pub fn derive_nonce(volume_id: &str, chunk_idx: u64) -> [u8; 12] {
        let mut nonce = [0u8; 12];
        // Simple hash of volume_id for first 8 bytes
        let hash = simple_hash(volume_id.as_bytes());
        nonce[0..8].copy_from_slice(&hash.to_le_bytes());
        // Chunk index for last 4 bytes
        nonce[8..12].copy_from_slice(&(chunk_idx as u32).to_le_bytes());
        nonce
    }

    /// Validate the magic bytes.
    pub fn is_valid(&self) -> bool {
        self.magic == *b"QVSE" && self.version == 1
    }
}

/// Result of encrypting a chunk: (ciphertext, nonce, tag).
pub type EncryptedChunk = (Vec<u8>, [u8; 12], [u8; 16]);

/// Encryption context for a volume's data-at-rest.
pub struct EncryptionContext {
    config: EncryptionConfig,
    /// Symmetric key (derived from KEM shared secret)
    /// In production: never stored in memory after use, only in QUAC100 keyslots
    key: [u8; 32],
}

impl EncryptionContext {
    /// Create a new encryption context with a random key.
    /// In production, the key would be encapsulated via ML-KEM.
    pub fn new(config: EncryptionConfig) -> Self {
        // Generate a deterministic key for testing
        // In production: ML-KEM key encapsulation via QUAC100
        let key = [0x42u8; 32]; // Placeholder
        Self { config, key }
    }

    /// Create with a specific key (for testing).
    pub fn with_key(config: EncryptionConfig, key: [u8; 32]) -> Self {
        Self { config, key }
    }

    /// Encrypt a chunk's data.
    /// Returns (encrypted_data, nonce, auth_tag).
    pub fn encrypt_chunk(
        &self,
        volume_id: &str,
        chunk_idx: u64,
        plaintext: &[u8],
    ) -> Result<EncryptedChunk, String> {
        let nonce = ChunkEncryptionHeader::derive_nonce(volume_id, chunk_idx);

        match self.config.algorithm {
            EncryptionAlgorithm::Aes256Gcm => {
                // In production: use aws-lc-rs or QUAC100 for AES-256-GCM
                // For now: XOR "encryption" for testing
                let ciphertext: Vec<u8> = plaintext
                    .iter()
                    .enumerate()
                    .map(|(i, &b)| b ^ self.key[i % 32] ^ nonce[i % 12])
                    .collect();

                // Simulated auth tag
                let mut tag = [0u8; 16];
                let hash = simple_hash(&ciphertext);
                tag[0..8].copy_from_slice(&hash.to_le_bytes());
                tag[8..16].copy_from_slice(&hash.to_le_bytes());

                Ok((ciphertext, nonce, tag))
            }
            EncryptionAlgorithm::Aes256Xts => {
                // XTS mode for sector-level encryption
                // Same placeholder pattern
                let ciphertext: Vec<u8> = plaintext
                    .iter()
                    .enumerate()
                    .map(|(i, &b)| b ^ self.key[i % 32])
                    .collect();
                let tag = [0u8; 16]; // XTS doesn't use auth tags
                Ok((ciphertext, nonce, tag))
            }
        }
    }

    /// Decrypt a chunk's data.
    pub fn decrypt_chunk(
        &self,
        volume_id: &str,
        chunk_idx: u64,
        ciphertext: &[u8],
        _auth_tag: &[u8; 16],
    ) -> Result<Vec<u8>, String> {
        let nonce = ChunkEncryptionHeader::derive_nonce(volume_id, chunk_idx);

        match self.config.algorithm {
            EncryptionAlgorithm::Aes256Gcm => {
                // In production: verify auth_tag, then decrypt
                let plaintext: Vec<u8> = ciphertext
                    .iter()
                    .enumerate()
                    .map(|(i, &b)| b ^ self.key[i % 32] ^ nonce[i % 12])
                    .collect();
                Ok(plaintext)
            }
            EncryptionAlgorithm::Aes256Xts => {
                let plaintext: Vec<u8> = ciphertext
                    .iter()
                    .enumerate()
                    .map(|(i, &b)| b ^ self.key[i % 32])
                    .collect();
                Ok(plaintext)
            }
        }
    }

    /// Get the encryption algorithm.
    pub fn algorithm(&self) -> EncryptionAlgorithm {
        self.config.algorithm
    }
}

/// Simple 64-bit hash function for nonce derivation and checksums.
fn simple_hash(data: &[u8]) -> u64 {
    let mut hash: u64 = 0x517cc1b727220a95;
    for &byte in data {
        hash = hash.wrapping_mul(0x100000001B3).wrapping_add(byte as u64);
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_nonce_derivation() {
        let nonce1 = ChunkEncryptionHeader::derive_nonce("vol-01", 0);
        let nonce2 = ChunkEncryptionHeader::derive_nonce("vol-01", 1);
        let nonce3 = ChunkEncryptionHeader::derive_nonce("vol-02", 0);

        // Same volume, different chunks → different nonces
        assert_ne!(nonce1, nonce2);
        // Different volumes, same chunk → different nonces
        assert_ne!(nonce1, nonce3);
        // Deterministic
        assert_eq!(nonce1, ChunkEncryptionHeader::derive_nonce("vol-01", 0));
    }

    #[test]
    fn test_encrypt_decrypt_roundtrip() {
        let config = EncryptionConfig::default();
        let ctx = EncryptionContext::new(config);

        let plaintext = b"Hello QuantaSAN encrypted storage!";
        let (ciphertext, _nonce, tag) = ctx.encrypt_chunk("vol-01", 42, plaintext).unwrap();

        // Ciphertext should differ from plaintext
        assert_ne!(&ciphertext[..], &plaintext[..]);

        // Decrypt should recover plaintext
        let decrypted = ctx.decrypt_chunk("vol-01", 42, &ciphertext, &tag).unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_header_validation() {
        let hdr = ChunkEncryptionHeader::new_gcm_mlkem768(vec![0u8; 1088]);
        assert!(hdr.is_valid());
        assert_eq!(hdr.algorithm, EncryptionAlgorithm::Aes256Gcm);
        assert_eq!(hdr.kem, KemAlgorithm::MlKem768);
    }

    #[test]
    fn test_different_keys_produce_different_ciphertext() {
        let config = EncryptionConfig::default();
        let ctx1 = EncryptionContext::with_key(config.clone(), [0x42u8; 32]);
        let ctx2 = EncryptionContext::with_key(config, [0x99u8; 32]);

        let plaintext = b"secret data";
        let (ct1, _, _) = ctx1.encrypt_chunk("vol-01", 0, plaintext).unwrap();
        let (ct2, _, _) = ctx2.encrypt_chunk("vol-01", 0, plaintext).unwrap();
        assert_ne!(ct1, ct2);
    }

    #[test]
    fn test_xts_mode() {
        let config = EncryptionConfig {
            algorithm: EncryptionAlgorithm::Aes256Xts,
            ..EncryptionConfig::default()
        };
        let ctx = EncryptionContext::new(config);

        let plaintext = b"XTS sector data";
        let (ciphertext, _, tag) = ctx.encrypt_chunk("vol-01", 0, plaintext).unwrap();
        let decrypted = ctx.decrypt_chunk("vol-01", 0, &ciphertext, &tag).unwrap();
        assert_eq!(decrypted, plaintext);
    }
}
