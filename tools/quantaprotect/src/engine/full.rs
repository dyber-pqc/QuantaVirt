// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// Copyright (c) 2024 Dyber, Inc.
//
// Full backup engine. Reads all disk blocks, compresses with LZ4,
// optionally encrypts with AES-256-GCM, writes to target.

use super::BackupJob;
use crate::crypto::stream::EncryptStream;
use crate::manifest::Manifest;
use crate::target::BackupTarget;
use anyhow::{Context, Result};
use lz4_flex::compress_prepend_size;
use sha3::{Digest, Sha3_256};

pub struct FullBackupEngine {
    encrypt: bool,
    compress: bool,
    block_size: u32,
    generation: u64,
}

impl FullBackupEngine {
    pub fn new(block_size: u32, encrypt: bool, compress: bool) -> Self {
        Self {
            encrypt,
            compress,
            block_size,
            generation: 0,
        }
    }

    /// Record the CBT generation the disk was captured at. The next
    /// incremental must carry the bitmap for exactly `generation + 1`.
    pub fn with_generation(mut self, generation: u64) -> Self {
        self.generation = generation;
        self
    }

    pub async fn run(
        &self,
        disk_data: &[u8],
        vm_id: &str,
        vm_name: &str,
        target: &dyn BackupTarget,
        job: &mut BackupJob,
    ) -> Result<Manifest> {
        let disk_size = disk_data.len() as u64;
        let total_blocks = disk_size.div_ceil(self.block_size as u64);

        let mut manifest = Manifest::new_full(vm_id, vm_name, disk_size, self.block_size);
        manifest.generation = self.generation;
        manifest.compression = if self.compress { "lz4" } else { "none" }.into();
        // Backup key (Argon2id, fresh salt) for the wrapped DEK and the
        // manifest MAC; fails closed if encryption is asked for without one.
        let keys = crate::crypto::begin_backup(&mut manifest, self.encrypt)?;
        job.start();
        job.blocks_total = total_blocks;

        let mut output = Vec::new();
        let mut enc_stream = if self.encrypt {
            Some(EncryptStream::new())
        } else {
            None
        };
        let mut data_hasher = Sha3_256::new();

        for block_idx in 0..total_blocks {
            let offset = block_idx as usize * self.block_size as usize;
            let end = (offset + self.block_size as usize).min(disk_data.len());
            let block = &disk_data[offset..end];

            let processed = if self.compress {
                compress_prepend_size(block)
            } else {
                block.to_vec()
            };

            let final_data = if let Some(ref mut enc) = enc_stream {
                enc.encrypt_block_data(&processed)
                    .context("encrypt block")?
            } else {
                processed
            };

            data_hasher.update(&final_data);
            // Length-frame each stored block (4-byte LE prefix) so the restore
            // path can split a stream of variable-length compressed/encrypted
            // blocks back into individual blocks.
            output.extend_from_slice(&(final_data.len() as u32).to_le_bytes());
            output.extend_from_slice(&final_data);

            job.update_progress(block_idx + 1, total_blocks, output.len() as u64);
        }

        manifest.size_bytes = output.len() as u64;
        manifest.checksums.data = hex::encode(data_hasher.finalize());

        if let Some(ref enc) = enc_stream {
            let keys = keys
                .as_ref()
                .context("encrypted backup without a backup key")?;
            manifest.encryption = Some(crate::manifest::EncryptionInfo {
                algorithm: "AES-256-GCM/KEK-wrap".into(),
                // The DEK is stored wrapped under the backup KEK, never in
                // plaintext.
                encapsulated_key: keys.wrap_dek(enc.dek()).context("wrap backup data key")?,
                key_id: crate::crypto::BACKUP_KEY_ENV.into(),
            });
        }

        let manifest_json = manifest.to_json()?;
        let mut mh = Sha3_256::new();
        mh.update(manifest_json.as_bytes());
        manifest.checksums.manifest = hex::encode(mh.finalize());
        crate::crypto::seal_manifest(&mut manifest, keys.as_ref())?;

        let backup_id = manifest.backup_id.to_string();
        target
            .write_data(&backup_id, &output)
            .await
            .context("write backup data")?;
        target
            .write_manifest(&backup_id, &manifest)
            .await
            .context("write manifest")?;

        job.complete(manifest.backup_id);
        tracing::info!(
            "full backup complete: {} blocks, {} bytes → {} bytes",
            total_blocks,
            disk_size,
            manifest.size_bytes
        );

        Ok(manifest)
    }
}
