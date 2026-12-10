// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// Copyright (c) 2024 Dyber, Inc.
//
// Restore engine. Reconstructs a disk from a backup chain by applying
// the full backup and then each incremental's dirty blocks in order.

use crate::cbt::bitmap::BlockBitmap;
use crate::crypto::stream::DecryptStream;
use crate::manifest::{BackupType, Manifest};
use crate::target::BackupTarget;
use anyhow::{bail, Context, Result};
use lz4_flex::decompress_size_prepended;
use sha3::{Digest, Sha3_256};

#[allow(dead_code)]
pub struct RestoreEngine {
    decrypt: bool,
    decompress: bool,
}

impl RestoreEngine {
    pub fn new(decrypt: bool, decompress: bool) -> Self {
        Self {
            decrypt,
            decompress,
        }
    }

    /// Whether a backup's blocks are LZ4-compressed. Manifests written by
    /// this version record "none" for uncompressed data; older manifests
    /// always said "lz4", so for those the caller's flag decides.
    fn decompresses(&self, manifest: &Manifest) -> bool {
        self.decompress && !manifest.compression.eq_ignore_ascii_case("none")
    }

    pub async fn restore_chain(
        &self,
        chain: &[&Manifest],
        target: &dyn BackupTarget,
    ) -> Result<Vec<u8>> {
        if chain.is_empty() {
            bail!("empty restore chain");
        }

        let full = chain[0];
        if full.backup_type != BackupType::Full {
            bail!("first entry in chain must be a full backup");
        }

        let mut disk = self
            .restore_full(full, target)
            .await
            .context("restore full backup")?;

        for inc in &chain[1..] {
            if inc.backup_type != BackupType::Incremental {
                bail!("expected incremental backup, got {:?}", inc.backup_type);
            }
            self.apply_incremental(inc, target, &mut disk)
                .await
                .context("apply incremental")?;
        }

        Ok(disk)
    }

    async fn restore_full(
        &self,
        manifest: &Manifest,
        target: &dyn BackupTarget,
    ) -> Result<Vec<u8>> {
        let backup_id = manifest.backup_id.to_string();
        let data = target.read_data(&backup_id).await?;

        let block_size = manifest.blocks.block_size as usize;
        let decompress = self.decompresses(manifest);
        let total_blocks = manifest.blocks.total_blocks;
        let disk_size = manifest.disk_size_bytes as usize;

        let mut disk = vec![0u8; disk_size];
        let mut dec = match manifest.encryption.as_ref() {
            Some(enc) => {
                // Unwrap the DEK under the configured backup KEK; fails closed
                // if the key is missing/wrong or the wrapped blob was tampered.
                let dek = crate::crypto::unwrap_dek(&enc.encapsulated_key)
                    .context("unwrap backup data key")?;
                Some(DecryptStream::new(dek))
            }
            None => None,
        };

        let mut offset = 0;
        // Hash the stored ciphertext blocks to verify integrity against the
        // manifest before trusting the restored data.
        let mut data_hasher = Sha3_256::new();
        for block_idx in 0..total_blocks {
            // Each stored block is length-framed with a 4-byte LE prefix.
            if offset + 4 > data.len() {
                break;
            }
            let block_len = u32::from_le_bytes([
                data[offset],
                data[offset + 1],
                data[offset + 2],
                data[offset + 3],
            ]) as usize;
            offset += 4;
            if offset + block_len > data.len() {
                bail!("truncated backup data for block {}", block_idx);
            }
            let chunk = &data[offset..offset + block_len];
            offset += block_len;
            data_hasher.update(chunk);

            let decrypted = if let Some(ref mut d) = dec {
                d.decrypt_block_data(chunk).context("decrypt block")?
            } else {
                chunk.to_vec()
            };

            let decompressed = if decompress {
                decompress_size_prepended(&decrypted)
                    .map_err(|e| anyhow::anyhow!("decompress: {}", e))?
            } else {
                decrypted
            };

            let disk_offset = block_idx as usize * block_size;
            let end = (disk_offset + decompressed.len()).min(disk_size);
            let copy_len = end - disk_offset;
            disk[disk_offset..disk_offset + copy_len].copy_from_slice(&decompressed[..copy_len]);
        }

        // SECURITY: fail closed if the stored data does not match the manifest's
        // recorded SHA3-256 — detects corruption or tampering of the backup.
        if !manifest.checksums.data.is_empty() {
            let actual = hex::encode(data_hasher.finalize());
            if actual != manifest.checksums.data {
                bail!(
                    "backup data checksum mismatch (manifest {}, computed {}) — \
                     refusing to restore corrupted/tampered data",
                    manifest.checksums.data,
                    actual
                );
            }
        }

        Ok(disk)
    }

    async fn apply_incremental(
        &self,
        manifest: &Manifest,
        target: &dyn BackupTarget,
        disk: &mut [u8],
    ) -> Result<()> {
        let backup_id = manifest.backup_id.to_string();
        let data = target.read_data(&backup_id).await?;
        let bitmap_bytes = target.read_bitmap(&backup_id).await?;

        let bitmap = BlockBitmap::from_bytes(
            &bitmap_bytes,
            manifest.blocks.total_blocks,
            manifest.blocks.block_size,
            manifest.generation,
        );

        let block_size = manifest.blocks.block_size as usize;
        let decompress = self.decompresses(manifest);
        let mut dec = match manifest.encryption.as_ref() {
            Some(enc) => {
                // Unwrap the DEK under the configured backup KEK; fails closed
                // if the key is missing/wrong or the wrapped blob was tampered.
                let dek = crate::crypto::unwrap_dek(&enc.encapsulated_key)
                    .context("unwrap backup data key")?;
                Some(DecryptStream::new(dek))
            }
            None => None,
        };

        let mut data_offset = 0;
        let mut data_hasher = Sha3_256::new();
        for block_idx in bitmap.dirty_block_iter() {
            // Each stored block is length-framed with a 4-byte LE prefix.
            if data_offset + 4 > data.len() {
                break;
            }
            let block_len = u32::from_le_bytes([
                data[data_offset],
                data[data_offset + 1],
                data[data_offset + 2],
                data[data_offset + 3],
            ]) as usize;
            data_offset += 4;
            if data_offset + block_len > data.len() {
                bail!("truncated incremental data for block {}", block_idx);
            }
            let chunk = &data[data_offset..data_offset + block_len];
            data_offset += block_len;
            data_hasher.update(chunk);

            let decrypted = if let Some(ref mut d) = dec {
                d.decrypt_block_data(chunk).context("decrypt inc block")?
            } else {
                chunk.to_vec()
            };

            let decompressed = if decompress {
                decompress_size_prepended(&decrypted)
                    .map_err(|e| anyhow::anyhow!("decompress: {}", e))?
            } else {
                decrypted
            };

            let disk_offset = block_idx as usize * block_size;
            let end = (disk_offset + decompressed.len()).min(disk.len());
            let copy_len = end - disk_offset;
            disk[disk_offset..disk_offset + copy_len].copy_from_slice(&decompressed[..copy_len]);
        }

        // SECURITY: verify the incremental's stored data against its manifest.
        if !manifest.checksums.data.is_empty() {
            let actual = hex::encode(data_hasher.finalize());
            if actual != manifest.checksums.data {
                bail!(
                    "incremental data checksum mismatch (manifest {}, computed {}) — \
                     refusing to apply corrupted/tampered increment",
                    manifest.checksums.data,
                    actual
                );
            }
        }

        Ok(())
    }
}
