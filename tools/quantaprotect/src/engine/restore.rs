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

/// The length-framed stored blocks of a backup's data (4-byte LE length,
/// then the block), at most `max` of them.
fn frames<'a>(data: &'a [u8], max: u64, what: &str) -> Result<Vec<&'a [u8]>> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while (out.len() as u64) < max && off + 4 <= data.len() {
        let len =
            u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]]) as usize;
        off += 4;
        if len > data.len() - off {
            bail!("truncated {} data for block {}", what, out.len());
        }
        out.push(&data[off..off + len]);
        off += len;
    }
    Ok(out)
}

/// SECURITY: the stored blocks must match the manifest's SHA3-256 before
/// any of them is decrypted or decompressed: corrupted or tampered data is
/// refused as a whole, never fed to the decoders.
fn check_data(frames: &[&[u8]], manifest: &Manifest, what: &str) -> Result<()> {
    let mut h = Sha3_256::new();
    for f in frames {
        h.update(f);
    }
    let actual = hex::encode(h.finalize());
    if actual != manifest.checksums.data {
        bail!(
            "{} data checksum mismatch (manifest {:?}, computed {}) — \
             refusing to restore corrupted/tampered data",
            what,
            manifest.checksums.data,
            actual
        );
    }
    Ok(())
}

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

        // Authenticate the manifest (and get its DEK) before trusting any of
        // it; fails closed on a bad or missing MAC or a wrong key.
        let mut dec = crate::crypto::open_manifest(manifest)?.map(DecryptStream::new);
        let mut disk = vec![0u8; disk_size];

        let stored = frames(&data, total_blocks, "backup")?;
        check_data(&stored, manifest, "backup")?;
        for (block_idx, chunk) in stored.into_iter().enumerate() {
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

            let disk_offset = block_idx * block_size;
            if disk_offset >= disk_size {
                break;
            }
            let end = (disk_offset + decompressed.len()).min(disk_size);
            let copy_len = end - disk_offset;
            disk[disk_offset..disk_offset + copy_len].copy_from_slice(&decompressed[..copy_len]);
        }

        Ok(disk)
    }

    async fn apply_incremental(
        &self,
        manifest: &Manifest,
        target: &dyn BackupTarget,
        disk: &mut [u8],
    ) -> Result<()> {
        let mut dec = crate::crypto::open_manifest(manifest)?.map(DecryptStream::new);
        let backup_id = manifest.backup_id.to_string();
        let data = target.read_data(&backup_id).await?;
        let bitmap_bytes = target.read_bitmap(&backup_id).await?;
        // Manifests from version 2 on record the bitmap's hash.
        if let Some(expected) = &manifest.checksums.bitmap {
            let actual = hex::encode(Sha3_256::digest(&bitmap_bytes));
            if &actual != expected {
                bail!(
                    "incremental bitmap checksum mismatch — refusing to apply tampered increment"
                );
            }
        }

        let bitmap = BlockBitmap::from_bytes(
            &bitmap_bytes,
            manifest.blocks.total_blocks,
            manifest.blocks.block_size,
            manifest.generation,
        );

        let block_size = manifest.blocks.block_size as usize;
        let decompress = self.decompresses(manifest);

        let dirty: Vec<u64> = bitmap.dirty_block_iter().collect();
        let stored = frames(&data, dirty.len() as u64, "incremental")?;
        check_data(&stored, manifest, "incremental")?;
        for (block_idx, chunk) in dirty.into_iter().zip(stored) {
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
            if disk_offset >= disk.len() {
                bail!(
                    "incremental block {} is past the end of the disk",
                    block_idx
                );
            }
            let end = (disk_offset + decompressed.len()).min(disk.len());
            let copy_len = end - disk_offset;
            disk[disk_offset..disk_offset + copy_len].copy_from_slice(&decompressed[..copy_len]);
        }

        Ok(())
    }
}
