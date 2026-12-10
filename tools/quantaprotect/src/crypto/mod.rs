// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// Copyright (c) 2024 Dyber, Inc.
//
// Backup encryption and manifest authentication.
//
// Each backup's blocks are encrypted with AES-256-GCM under a random data
// key (DEK). The DEK is stored in the manifest wrapped (AES-256-GCM) under a
// key-encryption key derived from the QUANTAPROTECT_BACKUP_KEY passphrase
// with Argon2id and a random per-backup salt, so a weak passphrase costs an
// attacker Argon2 work per guess. The same derivation gives a MAC key that
// authenticates the whole manifest (block hashes, bitmap hash, chain links,
// wrapped key), so whoever can write to the backup store cannot change what
// a restore puts back without the passphrase. There is no ML-KEM here: the
// keys are symmetric, from the passphrase.

pub mod stream;

use crate::manifest::{KdfInfo, Manifest};
use aes_gcm::aead::{Aead, KeyInit, OsRng};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{bail, Context, Result};
use rand::RngCore;
use sha3::{Digest, Sha3_256};
use zeroize::Zeroizing;

pub const NONCE_SIZE: usize = 12;
pub const TAG_SIZE: usize = 16;
pub const KEY_SIZE: usize = 32;

/// Environment variable holding the backup key-encryption passphrase.
pub const BACKUP_KEY_ENV: &str = "QUANTAPROTECT_BACKUP_KEY";
/// Set to 1 to restore backups whose manifest carries no MAC (written before
/// manifest version 2) while a backup key is configured. Without it such a
/// manifest is refused, since stripping the MAC is how a forged one would
/// look.
pub const ALLOW_UNAUTHENTICATED_ENV: &str = "QUANTAPROTECT_ALLOW_UNAUTHENTICATED_MANIFESTS";

/// Argon2id parameters for new backups (RFC 9106's second recommendation,
/// with one lane): 64 MiB, 3 passes.
const KDF_M_COST_KIB: u32 = 64 * 1024;
const KDF_T_COST: u32 = 3;
const KDF_P_COST: u32 = 1;
const KDF_SALT_LEN: usize = 16;
/// Bounds accepted from a stored manifest, so a tampered one cannot ask for
/// an absurd amount of memory or time.
const KDF_MAX_M_COST_KIB: u32 = 1024 * 1024;
const KDF_MAX_T_COST: u32 = 16;
const KDF_MAX_P_COST: u32 = 16;

pub fn generate_dek() -> [u8; KEY_SIZE] {
    let mut key = [0u8; KEY_SIZE];
    OsRng.fill_bytes(&mut key);
    key
}

fn passphrase() -> Option<Zeroizing<String>> {
    let pass = std::env::var(BACKUP_KEY_ENV).ok()?;
    if pass.is_empty() {
        None
    } else {
        Some(Zeroizing::new(pass))
    }
}

/// Keys for one backup: the KEK that wraps its DEK and the manifest MAC key.
pub struct BackupKeys {
    kek: Zeroizing<[u8; KEY_SIZE]>,
    mac_key: Zeroizing<[u8; KEY_SIZE]>,
}

fn sha3_label(label: &[u8], key: &[u8]) -> Zeroizing<[u8; KEY_SIZE]> {
    let mut h = Sha3_256::new();
    h.update(label);
    h.update(key);
    let mut out = Zeroizing::new([0u8; KEY_SIZE]);
    out.copy_from_slice(&h.finalize());
    out
}

impl BackupKeys {
    /// Fresh keys for a new backup: a new random salt. `None` when no backup
    /// key is configured.
    pub fn generate() -> Result<Option<(KdfInfo, BackupKeys)>> {
        if passphrase().is_none() {
            return Ok(None);
        }
        let mut salt = [0u8; KDF_SALT_LEN];
        OsRng.fill_bytes(&mut salt);
        let kdf = KdfInfo {
            algorithm: "argon2id".into(),
            salt: hex::encode(salt),
            m_cost_kib: KDF_M_COST_KIB,
            t_cost: KDF_T_COST,
            p_cost: KDF_P_COST,
        };
        let keys = Self::derive(&kdf)?;
        Ok(Some((kdf, keys)))
    }

    /// The keys of an existing backup, from its manifest's KDF record and the
    /// configured passphrase.
    pub fn derive(kdf: &KdfInfo) -> Result<BackupKeys> {
        let pass = passphrase().ok_or_else(|| {
            anyhow::anyhow!("this backup needs {} to verify and decrypt", BACKUP_KEY_ENV)
        })?;
        if kdf.algorithm != "argon2id" {
            bail!("unsupported backup key derivation {:?}", kdf.algorithm);
        }
        if kdf.m_cost_kib > KDF_MAX_M_COST_KIB
            || kdf.t_cost == 0
            || kdf.t_cost > KDF_MAX_T_COST
            || kdf.p_cost == 0
            || kdf.p_cost > KDF_MAX_P_COST
        {
            bail!("backup key derivation parameters out of range");
        }
        let salt = hex::decode(&kdf.salt).context("backup key salt")?;
        if salt.len() < 8 {
            bail!("backup key salt too short");
        }
        let params = argon2::Params::new(kdf.m_cost_kib, kdf.t_cost, kdf.p_cost, Some(KEY_SIZE))
            .map_err(|e| anyhow::anyhow!("argon2 parameters: {e}"))?;
        let argon =
            argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
        let mut master = Zeroizing::new([0u8; KEY_SIZE]);
        argon
            .hash_password_into(pass.as_bytes(), &salt, master.as_mut())
            .map_err(|e| anyhow::anyhow!("argon2: {e}"))?;
        Ok(BackupKeys {
            kek: sha3_label(b"quantaprotect-kek-v2\0", master.as_ref()),
            mac_key: sha3_label(b"quantaprotect-manifest-mac-v2\0", master.as_ref()),
        })
    }

    /// Wrap a DEK for the manifest: hex(nonce || AES-256-GCM(kek, dek)).
    pub fn wrap_dek(&self, dek: &[u8; KEY_SIZE]) -> Result<String> {
        wrap_with(&self.kek, dek)
    }

    pub fn unwrap_dek(&self, stored: &str) -> Result<[u8; KEY_SIZE]> {
        unwrap_with(&self.kek, stored)
    }

    /// MAC over the manifest with `mac` cleared: SHA3-256 keyed by prefix
    /// (SHA-3 is not open to length extension, so this is a sound MAC).
    pub fn mac(&self, manifest: &Manifest) -> Result<String> {
        let mut unsigned = manifest.clone();
        unsigned.mac = None;
        let body = serde_json::to_vec(&unsigned)?;
        let mut h = Sha3_256::new();
        h.update(b"quantaprotect-manifest-v2\0");
        h.update(self.mac_key.as_ref());
        h.update(&body);
        Ok(hex::encode(h.finalize()))
    }
}

/// Set up a new backup's keys on its manifest: records the KDF and returns
/// the keys. Fails if `encrypt` is asked for without a backup key.
pub fn begin_backup(manifest: &mut Manifest, encrypt: bool) -> Result<Option<BackupKeys>> {
    match BackupKeys::generate()? {
        Some((kdf, keys)) => {
            manifest.kdf = Some(kdf);
            Ok(Some(keys))
        }
        None if encrypt => bail!(
            "backup encryption requested but {} is not set — refusing to store \
             the data-encryption key in plaintext",
            BACKUP_KEY_ENV
        ),
        None => {
            tracing::warn!(
                "{} is not set: backup {} is neither encrypted nor authenticated",
                BACKUP_KEY_ENV,
                manifest.backup_id
            );
            Ok(None)
        }
    }
}

/// Seal a finished manifest (all other fields set) with its MAC.
pub fn seal_manifest(manifest: &mut Manifest, keys: Option<&BackupKeys>) -> Result<()> {
    manifest.mac = match keys {
        Some(k) => Some(k.mac(manifest)?),
        None => None,
    };
    Ok(())
}

/// Before restoring from `manifest`: check its MAC and return its DEK if the
/// backup is encrypted. Fails closed on a bad MAC, a missing MAC when a
/// backup key is configured (unless ALLOW_UNAUTHENTICATED_ENV=1), or a key
/// that cannot be unwrapped.
pub fn open_manifest(manifest: &Manifest) -> Result<Option<[u8; KEY_SIZE]>> {
    if let Some(kdf) = &manifest.kdf {
        let keys = BackupKeys::derive(kdf)?;
        let stored = manifest.mac.as_deref().ok_or_else(|| {
            anyhow::anyhow!("backup manifest has key derivation but no MAC — refusing it")
        })?;
        let expected = keys.mac(manifest)?;
        if !constant_time_eq(stored.as_bytes(), expected.as_bytes()) {
            bail!(
                "backup manifest {} failed authentication (tampered, or a different {})",
                manifest.backup_id,
                BACKUP_KEY_ENV
            );
        }
        return match &manifest.encryption {
            Some(enc) => Ok(Some(
                keys.unwrap_dek(&enc.encapsulated_key)
                    .context("unwrap backup data key")?,
            )),
            None => Ok(None),
        };
    }

    // No KDF record: a manifest from before version 2 (or one stripped of
    // its authentication).
    if manifest.mac.is_some() {
        bail!("backup manifest has a MAC but no key derivation record");
    }
    let allow = std::env::var(ALLOW_UNAUTHENTICATED_ENV).is_ok_and(|v| v == "1");
    if passphrase().is_some() && !allow {
        bail!(
            "backup manifest {} is not authenticated (written before manifest version 2, \
             or altered). Set {}=1 to restore it anyway.",
            manifest.backup_id,
            ALLOW_UNAUTHENTICATED_ENV
        );
    }
    tracing::warn!(
        "restoring from unauthenticated backup manifest {}",
        manifest.backup_id
    );
    match &manifest.encryption {
        Some(enc) => {
            let kek = legacy_kek().ok_or_else(|| {
                anyhow::anyhow!(
                    "encrypted backup requires {} to unwrap the data key",
                    BACKUP_KEY_ENV
                )
            })?;
            Ok(Some(
                unwrap_with(&kek, &enc.encapsulated_key).context("unwrap backup data key")?,
            ))
        }
        None => Ok(None),
    }
}

/// The pre-version-2 KEK: SHA3-256 of a label and the passphrase, unsalted.
/// Only used to read old backups.
fn legacy_kek() -> Option<Zeroizing<[u8; KEY_SIZE]>> {
    let pass = passphrase()?;
    Some(sha3_label(
        b"quantaprotect-backup-kek-v1\0",
        pass.as_bytes(),
    ))
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn wrap_with(kek: &[u8; KEY_SIZE], dek: &[u8; KEY_SIZE]) -> Result<String> {
    let nonce = generate_nonce();
    let ct = encrypt_block(kek, &nonce, dek)?;
    let mut out = Vec::with_capacity(NONCE_SIZE + ct.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(hex::encode(out))
}

fn unwrap_with(kek: &[u8; KEY_SIZE], stored: &str) -> Result<[u8; KEY_SIZE]> {
    let raw = hex::decode(stored).map_err(|e| anyhow::anyhow!("wrapped key hex: {}", e))?;
    if raw.len() < NONCE_SIZE + TAG_SIZE {
        bail!("wrapped key too short");
    }
    let mut nonce = [0u8; NONCE_SIZE];
    nonce.copy_from_slice(&raw[..NONCE_SIZE]);
    let dek_bytes = Zeroizing::new(decrypt_block(kek, &nonce, &raw[NONCE_SIZE..])?);
    if dek_bytes.len() != KEY_SIZE {
        bail!("unwrapped key wrong size");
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
