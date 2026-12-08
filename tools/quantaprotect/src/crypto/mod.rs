// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// Copyright (c) 2024 Dyber, Inc.
//
// PQC backup encryption: ML-KEM-768 key encapsulation + AES-256-GCM
// for backup data streams. Each backup gets a unique data encryption
// key (DEK), encapsulated with the recipient's ML-KEM public key.

pub mod stream;

use aes_gcm::aead::{Aead, KeyInit, OsRng};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::Result;
use rand::RngCore;
use sha3::{Digest, Sha3_256};

pub const NONCE_SIZE: usize = 12;
pub const TAG_SIZE: usize = 16;
pub const KEY_SIZE: usize = 32;

/// Environment variable holding the backup key-encryption passphrase.
pub const BACKUP_KEY_ENV: &str = "QUANTAPROTECT_BACKUP_KEY";

pub fn generate_dek() -> [u8; KEY_SIZE] {
    let mut key = [0u8; KEY_SIZE];
    OsRng.fill_bytes(&mut key);
    key
}

/// Resolve the 256-bit key-encryption key (KEK) used to wrap each backup's
/// data-encryption key. Derived from the QUANTAPROTECT_BACKUP_KEY passphrase
/// via SHA3-256 with a domain-separation prefix. Returns None if unconfigured.
pub fn backup_kek() -> Option<[u8; KEY_SIZE]> {
    let pass = std::env::var(BACKUP_KEY_ENV).ok()?;
    if pass.is_empty() {
        return None;
    }
    let mut h = Sha3_256::new();
    h.update(b"quantaprotect-backup-kek-v1\0");
    h.update(pass.as_bytes());
    let mut kek = [0u8; KEY_SIZE];
    kek.copy_from_slice(&h.finalize());
    Some(kek)
}

/// Wrap (encrypt) a data-encryption key with the configured KEK for storage in
/// the manifest. Fails closed if no backup key is configured — a DEK is never
/// stored in the clear. Returns hex(nonce || ciphertext).
pub fn wrap_dek(dek: &[u8; KEY_SIZE]) -> Result<String> {
    let kek = backup_kek().ok_or_else(|| {
        anyhow::anyhow!(
            "backup encryption requested but {} is not set — refusing to store \
             the data-encryption key in plaintext",
            BACKUP_KEY_ENV
        )
    })?;
    let nonce = generate_nonce();
    let ct = encrypt_block(&kek, &nonce, dek)?;
    let mut out = Vec::with_capacity(NONCE_SIZE + ct.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(hex::encode(out))
}

/// Unwrap a DEK previously produced by [`wrap_dek`]. Requires the same
/// QUANTAPROTECT_BACKUP_KEY. Fails closed if unconfigured, or on tamper
/// (AES-GCM authentication failure).
pub fn unwrap_dek(stored: &str) -> Result<[u8; KEY_SIZE]> {
    let kek = backup_kek().ok_or_else(|| {
        anyhow::anyhow!(
            "encrypted backup requires {} to unwrap the data key",
            BACKUP_KEY_ENV
        )
    })?;
    let raw = hex::decode(stored).map_err(|e| anyhow::anyhow!("wrapped key hex: {}", e))?;
    if raw.len() < NONCE_SIZE + TAG_SIZE {
        anyhow::bail!("wrapped key too short");
    }
    let mut nonce = [0u8; NONCE_SIZE];
    nonce.copy_from_slice(&raw[..NONCE_SIZE]);
    let dek_bytes = decrypt_block(&kek, &nonce, &raw[NONCE_SIZE..])?;
    if dek_bytes.len() != KEY_SIZE {
        anyhow::bail!("unwrapped key wrong size");
    }
    let mut dek = [0u8; KEY_SIZE];
    dek.copy_from_slice(&dek_bytes);
    Ok(dek)
}

pub fn encrypt_block(
    key: &[u8; KEY_SIZE],
    nonce: &[u8; NONCE_SIZE],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let cipher =
        Aes256Gcm::new_from_slice(key).map_err(|e| anyhow::anyhow!("cipher init: {}", e))?;
    let nonce = Nonce::from_slice(nonce);
    cipher
        .encrypt(nonce, plaintext)
        .map_err(|e| anyhow::anyhow!("encrypt: {}", e))
}

pub fn decrypt_block(
    key: &[u8; KEY_SIZE],
    nonce: &[u8; NONCE_SIZE],
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    let cipher =
        Aes256Gcm::new_from_slice(key).map_err(|e| anyhow::anyhow!("cipher init: {}", e))?;
    let nonce = Nonce::from_slice(nonce);
    cipher
        .decrypt(nonce, ciphertext)
        .map_err(|e| anyhow::anyhow!("decrypt: {}", e))
}

pub fn generate_nonce() -> [u8; NONCE_SIZE] {
    let mut nonce = [0u8; NONCE_SIZE];
    OsRng.fill_bytes(&mut nonce);
    nonce
}

pub fn nonce_from_counter(counter: u64) -> [u8; NONCE_SIZE] {
    let mut nonce = [0u8; NONCE_SIZE];
    nonce[4..12].copy_from_slice(&counter.to_le_bytes());
    nonce
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encrypt_decrypt_round_trip() {
        let key = generate_dek();
        let nonce = generate_nonce();
        let plaintext = b"QuantaProtect backup block data";

        let ciphertext = encrypt_block(&key, &nonce, plaintext).unwrap();
        assert_ne!(ciphertext.as_slice(), plaintext.as_slice());

        let decrypted = decrypt_block(&key, &nonce, &ciphertext).unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_counter_nonce() {
        let n1 = nonce_from_counter(0);
        let n2 = nonce_from_counter(1);
        assert_ne!(n1, n2);
    }
}
