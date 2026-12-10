// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// Copyright (c) 2024 Dyber, Inc.
//
// Incremental backup engine. Only writes blocks that are dirty
// according to the CBT bitmap, producing a much smaller backup.

use super::BackupJob;
use crate::cbt::bitmap::BlockBitmap;
use crate::crypto::stream::EncryptStream;
use crate::manifest::Manifest;
use crate::target::BackupTarget;
use anyhow::{Context, Result};
use lz4_flex::compress_prepend_size;
use sha3::{Digest, Sha3_256};

pub struct IncrementalBackupEngine {
    encrypt: bool,
    compress: bool,
}

impl IncrementalBackupEngine {
    pub fn new(encrypt: bool, compress: bool) -> Self {
        Self { encrypt, compress }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn run(
        &self,
        disk_data: &[u8],
        bitmap: &BlockBitmap,
        parent: &Manifest,
        vm_id: &str,
        vm_name: &str,
        target: &dyn BackupTarget,
        job: &mut BackupJob,
    ) -> Result<Manifest> {
        let dirty_count = bitmap.dirty_count();
        let mut manifest =
            Manifest::new_incremental(vm_id, vm_name, parent, bitmap.generation, dirty_count);
        manifest.compression = if self.compress { "lz4" } else { "none" }.into();

        job.start();
        job.blocks_total = dirty_count;

        let mut output = Vec::new();
        let mut enc_stream = if self.encrypt {
            Some(EncryptStream::new())
        } else {
            None
        };
        let mut data_hasher = Sha3_256::new();
        let mut blocks_written = 0u64;

        for block_idx in bitmap.dirty_block_iter() {
            let offset = block_idx as usize * bitmap.block_size as usize;
            let end = (offset + bitmap.block_size as usize).min(disk_data.len());
            if offset >= disk_data.len() {
                continue;
            }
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
            // Length-frame each stored block (4-byte LE prefix); see full.rs.
            output.extend_from_slice(&(final_data.len() as u32).to_le_bytes());
            output.extend_from_slice(&final_data);
            blocks_written += 1;
            job.update_progress(blocks_written, dirty_count, output.len() as u64);
        }

        manifest.size_bytes = output.len() as u64;
        manifest.checksums.data = hex::encode(data_hasher.finalize());

        if let Some(ref enc) = enc_stream {
            manifest.encryption = Some(crate::manifest::EncryptionInfo {
                algorithm: "AES-256-GCM/KEK-wrap".into(),
                // Store the DEK wrapped under the configured backup KEK, never
                // in plaintext. Fails closed if no backup key is configured.
                encapsulated_key: crate::crypto::wrap_dek(enc.dek())
                    .context("wrap backup data key")?,
                key_id: crate::crypto::BACKUP_KEY_ENV.into(),
            });
        }

        let bitmap_bytes = bitmap.to_bytes();
        let backup_id = manifest.backup_id.to_string();

        target
            .write_data(&backup_id, &output)
            .await
            .context("write incremental data")?;
        target
            .write_bitmap(&backup_id, &bitmap_bytes)
            .await
            .context("write bitmap")?;
        target
            .write_manifest(&backup_id, &manifest)
            .await
            .context("write manifest")?;

        job.complete(manifest.backup_id);
        tracing::info!(
            "incremental backup complete: {}/{} dirty blocks, {} bytes",
            dirty_count,
            bitmap.num_blocks,
            manifest.size_bytes
        );

        Ok(manifest)
    }
}
