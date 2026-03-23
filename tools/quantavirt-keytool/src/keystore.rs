// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// Copyright (c) 2024 Dyber, Inc.

//! File-based keystore for PQC keys.
//!
//! Keys are stored in `~/.quantavirt/keys/` as JSON metadata files
//! with separate binary files for public and secret key material.
//!
//! Directory layout:
//! ```text
//! ~/.quantavirt/keys/
//!   <uuid>.json          -- key metadata (algorithm, dates, fingerprint)
//!   <uuid>.pub            -- raw public key bytes
//!   <uuid>.sk             -- raw secret key bytes (encrypted placeholder)
//! ```

#![allow(dead_code)]

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::formats;
use crate::pqc_ops::{self, Algorithm};

/// Metadata for a stored key.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyMetadata {
    pub id: String,
    pub algorithm: String,
    pub fingerprint: String,
    pub public_key_size: usize,
    pub secret_key_size: usize,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub rotated_from: Option<String>,
}

/// The file-based keystore.
pub struct Keystore {
    base_dir: PathBuf,
}

impl Keystore {
    /// Open (or create) the default keystore at `~/.quantavirt/keys/`.
    pub fn open_default() -> Result<Self> {
        let home = dirs::home_dir().context("Cannot determine home directory")?;
        let base_dir = home.join(".quantavirt").join("keys");
        fs::create_dir_all(&base_dir)
            .with_context(|| format!("Failed to create keystore at {}", base_dir.display()))?;
        Ok(Self { base_dir })
    }

    /// Open a keystore at a specific directory.
    pub fn open_at(path: &Path) -> Result<Self> {
        fs::create_dir_all(path)
            .with_context(|| format!("Failed to create keystore at {}", path.display()))?;
        Ok(Self {
            base_dir: path.to_path_buf(),
        })
    }

    /// Generate a new key pair and store it.
    ///
    /// Returns the key ID (UUID) and metadata.
    pub fn generate(&self, algorithm: Algorithm, validity_days: u64) -> Result<KeyMetadata> {
        let keypair = pqc_ops::generate_keypair(algorithm)?;
        let id = Uuid::new_v4().to_string();
        let now = Utc::now();
        let expires = now + Duration::days(validity_days as i64);
        let fp = formats::fingerprint(&keypair.public_key);

        let meta = KeyMetadata {
            id: id.clone(),
            algorithm: algorithm.name().to_string(),
            fingerprint: fp,
            public_key_size: keypair.public_key.len(),
            secret_key_size: keypair.secret_key.len(),
            created_at: now,
            expires_at: expires,
            rotated_from: None,
        };

        // Write metadata.
        let meta_path = self.base_dir.join(format!("{}.json", id));
        let json = serde_json::to_string_pretty(&meta)?;
        fs::write(&meta_path, json)
            .with_context(|| format!("Failed to write {}", meta_path.display()))?;

        // Write public key.
        let pk_path = self.base_dir.join(format!("{}.pub", id));
        fs::write(&pk_path, &keypair.public_key)
            .with_context(|| format!("Failed to write {}", pk_path.display()))?;

        // Write secret key (in production this would be encrypted).
        let sk_path = self.base_dir.join(format!("{}.sk", id));
        fs::write(&sk_path, &keypair.secret_key)
            .with_context(|| format!("Failed to write {}", sk_path.display()))?;

        Ok(meta)
    }

    /// List all keys in the keystore.
    pub fn list(&self) -> Result<Vec<KeyMetadata>> {
        let mut keys = Vec::new();
        for entry in fs::read_dir(&self.base_dir)
            .with_context(|| format!("Failed to read {}", self.base_dir.display()))?
        {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("json") {
                let data = fs::read_to_string(&path)
                    .with_context(|| format!("Failed to read {}", path.display()))?;
                match serde_json::from_str::<KeyMetadata>(&data) {
                    Ok(meta) => keys.push(meta),
                    Err(e) => eprintln!("Warning: skipping {}: {}", path.display(), e),
                }
            }
        }
        keys.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        Ok(keys)
    }

    /// Look up a key by its ID (or unique prefix).
    pub fn get(&self, id_prefix: &str) -> Result<KeyMetadata> {
        let keys = self.list()?;
        let matches: Vec<_> = keys
            .into_iter()
            .filter(|k| k.id.starts_with(id_prefix))
            .collect();
        match matches.len() {
            0 => bail!("No key found matching '{}'", id_prefix),
            1 => Ok(matches.into_iter().next().unwrap()),
            n => bail!(
                "Ambiguous key prefix '{}': matches {} keys. Provide more characters.",
                id_prefix,
                n
            ),
        }
    }

    /// Read the raw public key bytes for a key ID.
    pub fn read_public_key(&self, id: &str) -> Result<Vec<u8>> {
        let path = self.base_dir.join(format!("{}.pub", id));
        fs::read(&path).with_context(|| format!("Failed to read {}", path.display()))
    }

    /// Read the raw secret key bytes for a key ID.
    pub fn read_secret_key(&self, id: &str) -> Result<Vec<u8>> {
        let path = self.base_dir.join(format!("{}.sk", id));
        fs::read(&path).with_context(|| format!("Failed to read {}", path.display()))
    }

    /// Inspect a key: return metadata plus PEM-formatted public key.
    pub fn inspect(&self, id_prefix: &str) -> Result<(KeyMetadata, String)> {
        let meta = self.get(id_prefix)?;
        let pk_bytes = self.read_public_key(&meta.id)?;
        let algorithm = Algorithm::from_str_name(&meta.algorithm)?;
        let pem = formats::encode_pem(algorithm, formats::KeyType::PublicKey, &pk_bytes);
        Ok((meta, pem))
    }

    /// Rotate a key: generate a new key pair for the same algorithm,
    /// linking it back to the old key ID.
    pub fn rotate(
        &self,
        id_prefix: &str,
        validity_days: u64,
    ) -> Result<(KeyMetadata, KeyMetadata)> {
        let old = self.get(id_prefix)?;
        let algorithm = Algorithm::from_str_name(&old.algorithm)?;

        let keypair = pqc_ops::generate_keypair(algorithm)?;
        let new_id = Uuid::new_v4().to_string();
        let now = Utc::now();
        let expires = now + Duration::days(validity_days as i64);
        let fp = formats::fingerprint(&keypair.public_key);

        let new_meta = KeyMetadata {
            id: new_id.clone(),
            algorithm: algorithm.name().to_string(),
            fingerprint: fp,
            public_key_size: keypair.public_key.len(),
            secret_key_size: keypair.secret_key.len(),
            created_at: now,
            expires_at: expires,
            rotated_from: Some(old.id.clone()),
        };

        // Write new key files.
        let meta_path = self.base_dir.join(format!("{}.json", new_id));
        fs::write(&meta_path, serde_json::to_string_pretty(&new_meta)?)?;

        let pk_path = self.base_dir.join(format!("{}.pub", new_id));
        fs::write(&pk_path, &keypair.public_key)?;

        let sk_path = self.base_dir.join(format!("{}.sk", new_id));
        fs::write(&sk_path, &keypair.secret_key)?;

        Ok((old, new_meta))
    }

    /// Verify a signature file against a data file using a stored key.
    pub fn verify_signature(
        &self,
        id_prefix: &str,
        signature_bytes: &[u8],
        message: &[u8],
    ) -> Result<bool> {
        let meta = self.get(id_prefix)?;
        let algorithm = Algorithm::from_str_name(&meta.algorithm)?;

        if !algorithm.is_signing() {
            bail!(
                "{} is a KEM algorithm and cannot verify signatures",
                meta.algorithm
            );
        }

        let pk = self.read_public_key(&meta.id)?;
        let sk = self.read_secret_key(&meta.id)?;
        pqc_ops::verify(algorithm, &pk, &sk, message, signature_bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;

    #[test]
    fn test_generate_and_list() {
        let dir = env::temp_dir().join("quantavirt-test-keystore");
        let _ = fs::remove_dir_all(&dir);

        let ks = Keystore::open_at(&dir).unwrap();
        let meta = ks.generate(Algorithm::MlKem768, 365).unwrap();
        assert_eq!(meta.algorithm, "ML-KEM-768");
        assert_eq!(meta.public_key_size, 1184);

        let keys = ks.list().unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].id, meta.id);

        let _ = fs::remove_dir_all(&dir);
    }
}
