// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// Copyright (c) 2024 Dyber, Inc.
//
// Streaming backup encryption. Each disk block is independently encrypted
// with AES-256-GCM using a counter-derived nonce, allowing random-access
// decryption during restore.

use super::{decrypt_block, encrypt_block, generate_dek, nonce_from_counter, KEY_SIZE};
use anyhow::Result;
use sha3::{Digest, Sha3_256};

pub struct EncryptStream {
    dek: [u8; KEY_SIZE],
    block_counter: u64,
    hasher: Sha3_256,
    pub total_plaintext_bytes: u64,
    pub total_ciphertext_bytes: u64,
}

impl Default for EncryptStream {
    fn default() -> Self {
        Self::new()
    }
}

impl EncryptStream {
    pub fn new() -> Self {
        Self {
            dek: generate_dek(),
            block_counter: 0,
            hasher: Sha3_256::new(),
            total_plaintext_bytes: 0,
            total_ciphertext_bytes: 0,
        }
    }

    pub fn with_key(dek: [u8; KEY_SIZE]) -> Self {
        Self {
            dek,
            block_counter: 0,
            hasher: Sha3_256::new(),
            total_plaintext_bytes: 0,
            total_ciphertext_bytes: 0,
        }
    }

    pub fn encrypt_block_data(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let nonce = nonce_from_counter(self.block_counter);
        self.block_counter += 1;

        self.hasher.update(plaintext);
        self.total_plaintext_bytes += plaintext.len() as u64;

        let ct = encrypt_block(&self.dek, &nonce, plaintext)?;
        self.total_ciphertext_bytes += ct.len() as u64;
        Ok(ct)
    }

    pub fn dek(&self) -> &[u8; KEY_SIZE] {
        &self.dek
    }

    pub fn finalize_hash(&self) -> String {
        let hasher = self.hasher.clone();
        hex::encode(hasher.finalize())
    }
}

pub struct DecryptStream {
    dek: [u8; KEY_SIZE],
    block_counter: u64,
}

impl DecryptStream {
    pub fn new(dek: [u8; KEY_SIZE]) -> Self {
        Self {
            dek,
            block_counter: 0,
        }
    }

    pub fn decrypt_block_data(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        let nonce = nonce_from_counter(self.block_counter);
        self.block_counter += 1;
        decrypt_block(&self.dek, &nonce, ciphertext)
    }

    pub fn decrypt_block_at(&self, ciphertext: &[u8], block_index: u64) -> Result<Vec<u8>> {
        let nonce = nonce_from_counter(block_index);
        decrypt_block(&self.dek, &nonce, ciphertext)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stream_round_trip() {
        let mut enc = EncryptStream::new();
        let dek = *enc.dek();

        let blocks: Vec<Vec<u8>> = (0..10).map(|i| vec![i as u8; 65536]).collect();

        let encrypted: Vec<Vec<u8>> = blocks
            .iter()
            .map(|b| enc.encrypt_block_data(b).unwrap())
            .collect();

        let mut dec = DecryptStream::new(dek);
        for (i, ct) in encrypted.iter().enumerate() {
            let pt = dec.decrypt_block_data(ct).unwrap();
            assert_eq!(pt, blocks[i]);
        }
    }

    #[test]
    fn test_random_access_decrypt() {
        let mut enc = EncryptStream::new();
        let dek = *enc.dek();

        let block5_data = vec![0x42u8; 4096];
        let mut encrypted = Vec::new();
        for i in 0..10 {
            let data = if i == 5 {
                &block5_data
            } else {
                &vec![0u8; 4096]
            };
            encrypted.push(enc.encrypt_block_data(data).unwrap());
        }

        let dec = DecryptStream::new(dek);
        let pt = dec.decrypt_block_at(&encrypted[5], 5).unwrap();
        assert_eq!(pt, block5_data);
    }
}
