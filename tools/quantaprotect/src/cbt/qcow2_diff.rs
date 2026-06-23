// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// Copyright (c) 2024 Dyber, Inc.
//
// Offline CBT via QCOW2 L2 table diffing. For stopped/offline VMs,
// we compare L2 tables between a baseline snapshot and the current
// state to determine which clusters changed.

use super::bitmap::BlockBitmap;
use anyhow::{bail, Context, Result};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

const QCOW2_MAGIC: u32 = 0x514649FB;
const _QCOW2_OFLAG_COMPRESSED: u64 = 1 << 62;
const QCOW2_OFFSET_MASK: u64 = 0x00FFFFFFFFFFFE00;

#[derive(Debug)]
#[allow(dead_code)]
struct Qcow2Header {
    version: u32,
    cluster_bits: u32,
    cluster_size: u32,
    size: u64,
    l1_size: u32,
    l1_table_offset: u64,
}

fn read_u32_be(r: &mut impl Read) -> Result<u32> {
    let mut buf = [0u8; 4];
    r.read_exact(&mut buf)?;
    Ok(u32::from_be_bytes(buf))
}

fn read_u64_be(r: &mut impl Read) -> Result<u64> {
    let mut buf = [0u8; 8];
    r.read_exact(&mut buf)?;
    Ok(u64::from_be_bytes(buf))
}

fn parse_header(f: &mut (impl Read + Seek)) -> Result<Qcow2Header> {
    f.seek(SeekFrom::Start(0))?;
    let magic = read_u32_be(f)?;
    if magic != QCOW2_MAGIC {
        bail!("not a QCOW2 file (magic={:#x})", magic);
    }
    let version = read_u32_be(f)?;
    let _backing_file_offset = read_u64_be(f)?;
    let _backing_file_size = read_u32_be(f)?;
    let cluster_bits = read_u32_be(f)?;
    let size = read_u64_be(f)?;
    let _crypt_method = read_u32_be(f)?;
    let l1_size = read_u32_be(f)?;
    let l1_table_offset = read_u64_be(f)?;

    let cluster_size = 1u32 << cluster_bits;

    Ok(Qcow2Header {
        version,
        cluster_bits,
        cluster_size,
        size,
        l1_size,
        l1_table_offset,
    })
}

fn read_l1_table(f: &mut (impl Read + Seek), hdr: &Qcow2Header) -> Result<Vec<u64>> {
    f.seek(SeekFrom::Start(hdr.l1_table_offset))?;
    let mut table = Vec::with_capacity(hdr.l1_size as usize);
    for _ in 0..hdr.l1_size {
        table.push(read_u64_be(f)?);
    }
    Ok(table)
}

fn read_l2_table(
    f: &mut (impl Read + Seek),
    offset: u64,
    entries: u32,
) -> Result<Vec<u64>> {
    f.seek(SeekFrom::Start(offset))?;
    let mut table = Vec::with_capacity(entries as usize);
    for _ in 0..entries {
        table.push(read_u64_be(f)?);
    }
    Ok(table)
}

/// Compare two QCOW2 images and return a bitmap of changed clusters.
///
/// `baseline` is a snapshot taken at the last backup; `current` is the
/// live disk. Any cluster whose L2 entry differs (allocated, moved, or
/// compressed differently) is marked dirty.
pub fn diff_qcow2(
    baseline_path: &Path,
    current_path: &Path,
) -> Result<BlockBitmap> {
    let mut base_f = std::fs::File::open(baseline_path)
        .context("open baseline QCOW2")?;
    let mut cur_f = std::fs::File::open(current_path)
        .context("open current QCOW2")?;

    let base_hdr = parse_header(&mut base_f)?;
    let cur_hdr = parse_header(&mut cur_f)?;

    if base_hdr.size != cur_hdr.size {
        bail!(
            "disk size mismatch: baseline={} vs current={}",
            base_hdr.size,
            cur_hdr.size
        );
    }
    if base_hdr.cluster_bits != cur_hdr.cluster_bits {
        bail!("cluster size mismatch");
    }

    let cluster_size = cur_hdr.cluster_size;
    let l2_entries = cluster_size / 8;
    let total_clusters = (cur_hdr.size + cluster_size as u64 - 1) / cluster_size as u64;

    let mut bitmap = BlockBitmap::new(cur_hdr.size, cluster_size);

    let base_l1 = read_l1_table(&mut base_f, &base_hdr)?;
    let cur_l1 = read_l1_table(&mut cur_f, &cur_hdr)?;

    let l1_len = base_l1.len().max(cur_l1.len());

    for l1_idx in 0..l1_len {
        let base_l2_offset = if l1_idx < base_l1.len() {
            base_l1[l1_idx] & QCOW2_OFFSET_MASK
        } else {
            0
        };
        let cur_l2_offset = if l1_idx < cur_l1.len() {
            cur_l1[l1_idx] & QCOW2_OFFSET_MASK
        } else {
            0
        };

        if base_l2_offset == 0 && cur_l2_offset == 0 {
            continue;
        }

        let base_l2 = if base_l2_offset != 0 {
            read_l2_table(&mut base_f, base_l2_offset, l2_entries)?
        } else {
            vec![0u64; l2_entries as usize]
        };

        let cur_l2 = if cur_l2_offset != 0 {
            read_l2_table(&mut cur_f, cur_l2_offset, l2_entries)?
        } else {
            vec![0u64; l2_entries as usize]
        };

        for l2_idx in 0..l2_entries as usize {
            let cluster_num = l1_idx as u64 * l2_entries as u64 + l2_idx as u64;
            if cluster_num >= total_clusters {
                break;
            }

            let base_entry = base_l2.get(l2_idx).copied().unwrap_or(0);
            let cur_entry = cur_l2.get(l2_idx).copied().unwrap_or(0);

            if base_entry != cur_entry {
                bitmap.set(cluster_num);
            }
        }
    }

    Ok(bitmap)
}
