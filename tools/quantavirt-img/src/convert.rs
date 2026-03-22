// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// Copyright (c) 2024 Dyber, Inc.

//! Disk image format conversion (raw <-> QCOW2).

#![allow(dead_code)]

use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use anyhow::{bail, Context, Result};

use crate::qcow2;

/// Detect image format by reading the first 4 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageFormat {
    Raw,
    Qcow2,
}

impl ImageFormat {
    /// Detect the format of an image file.
    pub fn detect(path: &Path) -> Result<Self> {
        let mut file = File::open(path)
            .with_context(|| format!("Failed to open {}", path.display()))?;
        let mut magic = [0u8; 4];
        file.read_exact(&mut magic)?;
        let magic_u32 = u32::from_be_bytes(magic);
        if magic_u32 == qcow2::QCOW2_MAGIC {
            Ok(Self::Qcow2)
        } else {
            Ok(Self::Raw)
        }
    }

    /// Display name.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Raw => "raw",
            Self::Qcow2 => "qcow2",
        }
    }
}

/// Convert a raw image to QCOW2 format.
///
/// Reads the raw image in cluster-sized chunks and writes only non-zero
/// clusters to the QCOW2 file (sparse conversion).
pub fn raw_to_qcow2(raw_path: &Path, qcow2_path: &Path) -> Result<()> {
    let raw_size = fs::metadata(raw_path)
        .with_context(|| format!("Failed to stat {}", raw_path.display()))?
        .len();

    if raw_size == 0 {
        bail!("Raw image is empty");
    }

    // Create the QCOW2 file with the same virtual size.
    qcow2::create(qcow2_path, raw_size)?;

    // Re-read the header we just wrote.
    let mut header = qcow2::read_header(qcow2_path)?;
    let cluster_size = header.cluster_size();

    // Calculate next free cluster (after header, refcount table, refcount block, L1 table).
    let l2_entries = cluster_size / 8;
    let bytes_per_l2 = l2_entries * cluster_size;
    let l1_size = raw_size.div_ceil(bytes_per_l2);
    let l1_clusters = (l1_size * 8).div_ceil(cluster_size);
    let mut next_free = 3 + l1_clusters; // header + rct + rcb + L1

    let mut raw_file = File::open(raw_path)?;
    let mut qcow2_file = qcow2::open_rw(qcow2_path)?;

    let total_clusters = raw_size.div_ceil(cluster_size);
    let mut written_clusters = 0u64;
    let mut buf = vec![0u8; cluster_size as usize];

    for ci in 0..total_clusters {
        // Read one cluster from the raw file.
        let offset = ci * cluster_size;
        raw_file.seek(SeekFrom::Start(offset))?;

        let remaining = raw_size - offset;
        let to_read = std::cmp::min(remaining, cluster_size) as usize;
        buf.iter_mut().for_each(|b| *b = 0);
        raw_file.read_exact(&mut buf[..to_read])?;

        // Skip zero clusters (sparse optimization).
        if buf.iter().all(|&b| b == 0) {
            continue;
        }

        qcow2::write_cluster(&mut qcow2_file, &mut header, ci, &buf, &mut next_free)?;
        written_clusters += 1;
    }

    qcow2_file.flush()?;

    println!(
        "Converted {} -> {} ({}/{} clusters written)",
        raw_path.display(),
        qcow2_path.display(),
        written_clusters,
        total_clusters
    );

    Ok(())
}

/// Convert a QCOW2 image to raw format.
///
/// Reads each cluster via L1->L2 lookup and writes it sequentially
/// to the output raw file. Unallocated clusters become zeros.
pub fn qcow2_to_raw(qcow2_path: &Path, raw_path: &Path) -> Result<()> {
    let header = qcow2::read_header(qcow2_path)?;
    let cluster_size = header.cluster_size();
    let total_clusters = header.size.div_ceil(cluster_size);

    let mut raw_file = File::create(raw_path)
        .with_context(|| format!("Failed to create {}", raw_path.display()))?;

    let mut written = 0u64;

    for ci in 0..total_clusters {
        let data = qcow2::read_cluster(qcow2_path, &header, ci)?;

        let offset = ci * cluster_size;
        let remaining = header.size - offset;
        let to_write = std::cmp::min(remaining, cluster_size) as usize;

        raw_file.write_all(&data[..to_write])?;
        written += 1;
    }

    raw_file.flush()?;

    println!(
        "Converted {} -> {} ({} clusters, {} bytes)",
        qcow2_path.display(),
        raw_path.display(),
        written,
        header.size
    );

    Ok(())
}
