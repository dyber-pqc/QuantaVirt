// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// Copyright (c) 2024 Dyber, Inc.

//! QCOW2 disk image format support (version 3).
//!
//! Implements creation, inspection, and consistency checking of QCOW2
//! images compatible with QEMU's qcow2 driver.

#![allow(dead_code)]

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use anyhow::{bail, Context, Result};
use byteorder::{BigEndian, ReadBytesExt, WriteBytesExt};

/// QCOW2 magic number: 'Q', 'F', 'I', 0xFB
pub const QCOW2_MAGIC: u32 = 0x514649FB;

/// QCOW2 version we create.
pub const QCOW2_VERSION: u32 = 3;

/// Default cluster bits (2^16 = 64 KB clusters).
pub const DEFAULT_CLUSTER_BITS: u32 = 16;

/// Refcount bits per entry.
pub const REFCOUNT_BITS: u32 = 16;

/// QCOW2 header (first 104 bytes for version 3).
#[derive(Debug, Clone)]
pub struct Qcow2Header {
    pub magic: u32,
    pub version: u32,
    pub backing_file_offset: u64,
    pub backing_file_size: u32,
    pub cluster_bits: u32,
    pub size: u64, // virtual size in bytes
    pub crypt_method: u32,
    pub l1_size: u32,
    pub l1_table_offset: u64,
    pub refcount_table_offset: u64,
    pub refcount_table_clusters: u32,
    pub nb_snapshots: u32,
    pub snapshots_offset: u64,

    // Version 3 additional fields.
    pub incompatible_features: u64,
    pub compatible_features: u64,
    pub autoclear_features: u64,
    pub refcount_order: u32, // log2(refcount_bits), typically 4 for 16-bit
    pub header_length: u32,
}

impl Qcow2Header {
    /// Read a QCOW2 header from a file.
    pub fn read_from<R: Read>(r: &mut R) -> Result<Self> {
        let magic = r.read_u32::<BigEndian>()?;
        if magic != QCOW2_MAGIC {
            bail!(
                "Not a QCOW2 file (magic: 0x{:08X}, expected 0x{:08X})",
                magic,
                QCOW2_MAGIC
            );
        }

        let version = r.read_u32::<BigEndian>()?;
        if !(2..=3).contains(&version) {
            bail!("Unsupported QCOW2 version: {}", version);
        }

        let backing_file_offset = r.read_u64::<BigEndian>()?;
        let backing_file_size = r.read_u32::<BigEndian>()?;
        let cluster_bits = r.read_u32::<BigEndian>()?;
        let size = r.read_u64::<BigEndian>()?;
        let crypt_method = r.read_u32::<BigEndian>()?;
        let l1_size = r.read_u32::<BigEndian>()?;
        let l1_table_offset = r.read_u64::<BigEndian>()?;
        let refcount_table_offset = r.read_u64::<BigEndian>()?;
        let refcount_table_clusters = r.read_u32::<BigEndian>()?;
        let nb_snapshots = r.read_u32::<BigEndian>()?;
        let snapshots_offset = r.read_u64::<BigEndian>()?;

        // Version 3 fields (default to 0 for version 2).
        let (
            incompatible_features,
            compatible_features,
            autoclear_features,
            refcount_order,
            header_length,
        ) = if version >= 3 {
            (
                r.read_u64::<BigEndian>()?,
                r.read_u64::<BigEndian>()?,
                r.read_u64::<BigEndian>()?,
                r.read_u32::<BigEndian>()?,
                r.read_u32::<BigEndian>()?,
            )
        } else {
            (0, 0, 0, 4, 72)
        };

        Ok(Self {
            magic,
            version,
            backing_file_offset,
            backing_file_size,
            cluster_bits,
            size,
            crypt_method,
            l1_size,
            l1_table_offset,
            refcount_table_offset,
            refcount_table_clusters,
            nb_snapshots,
            snapshots_offset,
            incompatible_features,
            compatible_features,
            autoclear_features,
            refcount_order,
            header_length,
        })
    }

    /// Write the header to a writer in big-endian format.
    pub fn write_to<W: Write>(&self, w: &mut W) -> Result<()> {
        w.write_u32::<BigEndian>(self.magic)?;
        w.write_u32::<BigEndian>(self.version)?;
        w.write_u64::<BigEndian>(self.backing_file_offset)?;
        w.write_u32::<BigEndian>(self.backing_file_size)?;
        w.write_u32::<BigEndian>(self.cluster_bits)?;
        w.write_u64::<BigEndian>(self.size)?;
        w.write_u32::<BigEndian>(self.crypt_method)?;
        w.write_u32::<BigEndian>(self.l1_size)?;
        w.write_u64::<BigEndian>(self.l1_table_offset)?;
        w.write_u64::<BigEndian>(self.refcount_table_offset)?;
        w.write_u32::<BigEndian>(self.refcount_table_clusters)?;
        w.write_u32::<BigEndian>(self.nb_snapshots)?;
        w.write_u64::<BigEndian>(self.snapshots_offset)?;

        // Version 3 fields.
        w.write_u64::<BigEndian>(self.incompatible_features)?;
        w.write_u64::<BigEndian>(self.compatible_features)?;
        w.write_u64::<BigEndian>(self.autoclear_features)?;
        w.write_u32::<BigEndian>(self.refcount_order)?;
        w.write_u32::<BigEndian>(self.header_length)?;

        Ok(())
    }

    /// Cluster size in bytes.
    pub fn cluster_size(&self) -> u64 {
        1u64 << self.cluster_bits
    }
}

/// Create a new, sparse QCOW2 image file.
///
/// Layout (all aligned to cluster boundaries):
///   Cluster 0: Header (padded to cluster size)
///   Cluster 1: Refcount table (one cluster)
///   Cluster 2: Refcount block 0 (one cluster)
///   Cluster 3+: L1 table (one or more clusters)
///
/// The image is sparse: no data clusters are allocated.
pub fn create(path: &Path, virtual_size: u64) -> Result<()> {
    let cluster_bits = DEFAULT_CLUSTER_BITS;
    let cluster_size: u64 = 1 << cluster_bits;

    // Each L1 entry covers one L2 table worth of clusters.
    // L2 entries per table = cluster_size / 8 (each entry is 8 bytes).
    let l2_entries = cluster_size / 8;
    let bytes_per_l2 = l2_entries * cluster_size;
    let l1_size = virtual_size.div_ceil(bytes_per_l2) as u32;
    let l1_table_bytes = (l1_size as u64) * 8;
    let l1_clusters = l1_table_bytes.div_ceil(cluster_size);

    // Layout.
    let header_offset: u64 = 0;
    let refcount_table_offset = cluster_size; // cluster 1
    let refcount_block_offset = cluster_size * 2; // cluster 2
    let l1_table_offset = cluster_size * 3; // cluster 3

    let total_clusters = 3 + l1_clusters;

    let header = Qcow2Header {
        magic: QCOW2_MAGIC,
        version: QCOW2_VERSION,
        backing_file_offset: 0,
        backing_file_size: 0,
        cluster_bits,
        size: virtual_size,
        crypt_method: 0,
        l1_size,
        l1_table_offset,
        refcount_table_offset,
        refcount_table_clusters: 1,
        nb_snapshots: 0,
        snapshots_offset: 0,
        incompatible_features: 0,
        compatible_features: 0,
        autoclear_features: 0,
        refcount_order: 4, // 2^4 = 16-bit refcounts
        header_length: 104,
    };

    let mut file =
        File::create(path).with_context(|| format!("Failed to create {}", path.display()))?;

    // Write header at offset 0.
    file.seek(SeekFrom::Start(header_offset))?;
    header.write_to(&mut file)?;

    // Pad header to cluster boundary.
    let pos = file.stream_position()?;
    if pos < cluster_size {
        let padding = vec![0u8; (cluster_size - pos) as usize];
        file.write_all(&padding)?;
    }

    // Write refcount table (cluster 1): one entry pointing to refcount block 0.
    file.seek(SeekFrom::Start(refcount_table_offset))?;
    file.write_u64::<BigEndian>(refcount_block_offset)?;
    // Pad rest of cluster with zeros.
    let pad = vec![0u8; (cluster_size - 8) as usize];
    file.write_all(&pad)?;

    // Write refcount block 0 (cluster 2): mark all metadata clusters as used (refcount=1).
    file.seek(SeekFrom::Start(refcount_block_offset))?;
    for _ in 0..total_clusters {
        file.write_u16::<BigEndian>(1)?; // refcount = 1
    }
    // Pad rest of cluster.
    let used = total_clusters * 2;
    if used < cluster_size {
        let pad = vec![0u8; (cluster_size - used) as usize];
        file.write_all(&pad)?;
    }

    // Write L1 table (cluster 3+): all zeros (no L2 tables allocated yet).
    file.seek(SeekFrom::Start(l1_table_offset))?;
    let l1_bytes = vec![0u8; (l1_clusters * cluster_size) as usize];
    file.write_all(&l1_bytes)?;

    file.flush()?;
    Ok(())
}

/// Display information about a QCOW2 image.
pub fn info(path: &Path) -> Result<()> {
    let mut file =
        File::open(path).with_context(|| format!("Failed to open {}", path.display()))?;

    let header = Qcow2Header::read_from(&mut file)?;
    let file_size = fs::metadata(path)?.len();

    println!("Image: {}", path.display());
    println!("Format: QCOW2 (version {})", header.version);
    println!(
        "Virtual size: {} ({} bytes)",
        format_size(header.size),
        header.size
    );
    println!(
        "Cluster size: {} ({} bytes)",
        format_size(header.cluster_size()),
        header.cluster_size()
    );
    println!("L1 table entries: {}", header.l1_size);
    println!("L1 table offset: 0x{:X}", header.l1_table_offset);
    println!(
        "Refcount table offset: 0x{:X}",
        header.refcount_table_offset
    );
    println!(
        "Refcount table clusters: {}",
        header.refcount_table_clusters
    );
    println!(
        "Disk usage: {} ({} bytes)",
        format_size(file_size),
        file_size
    );
    println!(
        "Encryption: {}",
        if header.crypt_method == 0 {
            "none"
        } else {
            "yes"
        }
    );
    println!("Snapshots: {}", header.nb_snapshots);

    if header.backing_file_offset != 0 {
        println!("Backing file offset: 0x{:X}", header.backing_file_offset);
    }

    Ok(())
}

/// Check a QCOW2 image for consistency.
pub fn check(path: &Path) -> Result<()> {
    let mut file =
        File::open(path).with_context(|| format!("Failed to open {}", path.display()))?;

    let file_size = fs::metadata(path)?.len();
    let header = Qcow2Header::read_from(&mut file)?;
    let mut errors = 0u32;
    let mut warnings = 0u32;

    println!("Checking {}", path.display());

    // 1. Validate magic and version.
    if header.magic != QCOW2_MAGIC {
        println!("ERROR: Invalid magic number: 0x{:08X}", header.magic);
        errors += 1;
    }
    if header.version < 2 || header.version > 3 {
        println!("ERROR: Unsupported version: {}", header.version);
        errors += 1;
    }

    // 2. Validate cluster_bits (must be 9..=21 per QEMU).
    if header.cluster_bits < 9 || header.cluster_bits > 21 {
        println!("ERROR: Invalid cluster_bits: {}", header.cluster_bits);
        errors += 1;
    }

    let cluster_size = header.cluster_size();

    // 3. Check L1 table is within file bounds.
    let l1_end = header.l1_table_offset + (header.l1_size as u64) * 8;
    if l1_end > file_size {
        println!(
            "ERROR: L1 table extends beyond file (offset 0x{:X}, {} entries, file size {})",
            header.l1_table_offset, header.l1_size, file_size
        );
        errors += 1;
    }

    // 4. Check refcount table is within file bounds.
    let rct_end =
        header.refcount_table_offset + (header.refcount_table_clusters as u64) * cluster_size;
    if rct_end > file_size {
        println!(
            "ERROR: Refcount table extends beyond file (offset 0x{:X}, {} clusters)",
            header.refcount_table_offset, header.refcount_table_clusters
        );
        errors += 1;
    }

    // 5. Validate L1 entries: each must be 0 or point within file.
    if l1_end <= file_size {
        file.seek(SeekFrom::Start(header.l1_table_offset))?;
        for i in 0..header.l1_size {
            let entry = file.read_u64::<BigEndian>()?;
            if entry != 0 {
                let l2_offset = entry & 0x00FFFFFFFFFFFE00; // mask flags
                if l2_offset >= file_size {
                    println!(
                        "ERROR: L1[{}] points beyond file: offset 0x{:X}",
                        i, l2_offset
                    );
                    errors += 1;
                }
            }
        }
    }

    // 6. Check expected L1 size.
    let l2_entries = cluster_size / 8;
    let bytes_per_l2 = l2_entries * cluster_size;
    let expected_l1 = header.size.div_ceil(bytes_per_l2) as u32;
    if header.l1_size < expected_l1 {
        println!(
            "WARNING: L1 table too small ({} entries, need {} for virtual size {})",
            header.l1_size,
            expected_l1,
            format_size(header.size)
        );
        warnings += 1;
    }

    // Summary.
    if errors == 0 && warnings == 0 {
        println!("No errors or warnings found.");
    } else {
        println!("\n{} error(s), {} warning(s) found.", errors, warnings);
    }

    if errors > 0 {
        bail!("Image check failed with {} error(s)", errors);
    }
    Ok(())
}

/// Read the QCOW2 header from a file (for use by convert).
pub fn read_header(path: &Path) -> Result<Qcow2Header> {
    let mut file =
        File::open(path).with_context(|| format!("Failed to open {}", path.display()))?;
    Qcow2Header::read_from(&mut file)
}

/// Open a QCOW2 file and read a data cluster via L1 -> L2 lookup.
///
/// Returns the decompressed cluster data, or zeros if unallocated.
pub fn read_cluster(path: &Path, header: &Qcow2Header, cluster_index: u64) -> Result<Vec<u8>> {
    let cluster_size = header.cluster_size();
    let l2_entries = cluster_size / 8;

    let l1_index = cluster_index / l2_entries;
    let l2_index = cluster_index % l2_entries;

    if l1_index >= header.l1_size as u64 {
        return Ok(vec![0u8; cluster_size as usize]);
    }

    let mut file = File::open(path)?;

    // Read L1 entry.
    file.seek(SeekFrom::Start(header.l1_table_offset + l1_index * 8))?;
    let l1_entry = file.read_u64::<BigEndian>()?;

    if l1_entry == 0 {
        return Ok(vec![0u8; cluster_size as usize]);
    }

    let l2_offset = l1_entry & 0x00FFFFFFFFFFFE00;

    // Read L2 entry.
    file.seek(SeekFrom::Start(l2_offset + l2_index * 8))?;
    let l2_entry = file.read_u64::<BigEndian>()?;

    if l2_entry == 0 {
        return Ok(vec![0u8; cluster_size as usize]);
    }

    let data_offset = l2_entry & 0x00FFFFFFFFFFFE00;

    // Read data cluster.
    let mut buf = vec![0u8; cluster_size as usize];
    file.seek(SeekFrom::Start(data_offset))?;
    file.read_exact(&mut buf)?;

    Ok(buf)
}

/// Write a data cluster to a QCOW2 file, allocating L2 tables as needed.
///
/// Returns the number of new clusters allocated.
pub fn write_cluster(
    file: &mut File,
    header: &mut Qcow2Header,
    cluster_index: u64,
    data: &[u8],
    next_free_cluster: &mut u64,
) -> Result<u64> {
    let cluster_size = header.cluster_size();
    let l2_entries = cluster_size / 8;

    let l1_index = cluster_index / l2_entries;
    let l2_index = cluster_index % l2_entries;
    let mut allocated = 0u64;

    if l1_index >= header.l1_size as u64 {
        bail!("Cluster index {} exceeds L1 table capacity", cluster_index);
    }

    // Read L1 entry.
    file.seek(SeekFrom::Start(header.l1_table_offset + l1_index * 8))?;
    let l1_entry = file.read_u64::<BigEndian>()?;

    let l2_offset = if l1_entry == 0 {
        // Allocate a new L2 table.
        let offset = *next_free_cluster * cluster_size;
        *next_free_cluster += 1;
        allocated += 1;

        // Zero-fill the new L2 table.
        file.seek(SeekFrom::Start(offset))?;
        let zeros = vec![0u8; cluster_size as usize];
        file.write_all(&zeros)?;

        // Update L1 entry.
        file.seek(SeekFrom::Start(header.l1_table_offset + l1_index * 8))?;
        file.write_u64::<BigEndian>(offset)?;

        offset
    } else {
        l1_entry & 0x00FFFFFFFFFFFE00
    };

    // Allocate a data cluster.
    let data_offset = *next_free_cluster * cluster_size;
    *next_free_cluster += 1;
    allocated += 1;

    // Write data.
    file.seek(SeekFrom::Start(data_offset))?;
    file.write_all(data)?;
    // Pad if data is shorter than a cluster.
    if (data.len() as u64) < cluster_size {
        let pad = vec![0u8; (cluster_size as usize) - data.len()];
        file.write_all(&pad)?;
    }

    // Update L2 entry.
    file.seek(SeekFrom::Start(l2_offset + l2_index * 8))?;
    file.write_u64::<BigEndian>(data_offset)?;

    Ok(allocated)
}

/// Open a QCOW2 file for read-write.
pub fn open_rw(path: &Path) -> Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .with_context(|| format!("Failed to open {}", path.display()))
}

/// Format a byte size as a human-readable string.
fn format_size(bytes: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = 1024 * KB;
    const GB: u64 = 1024 * MB;
    const TB: u64 = 1024 * GB;

    if bytes >= TB {
        format!("{:.1} TiB", bytes as f64 / TB as f64)
    } else if bytes >= GB {
        format!("{:.1} GiB", bytes as f64 / GB as f64)
    } else if bytes >= MB {
        format!("{:.1} MiB", bytes as f64 / MB as f64)
    } else if bytes >= KB {
        format!("{:.1} KiB", bytes as f64 / KB as f64)
    } else {
        format!("{} bytes", bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;

    #[test]
    fn test_create_and_read_header() {
        let path = env::temp_dir().join("test-qcow2-create.qcow2");
        let _ = fs::remove_file(&path);

        create(&path, 1024 * 1024 * 1024).unwrap(); // 1 GiB

        let header = read_header(&path).unwrap();
        assert_eq!(header.magic, QCOW2_MAGIC);
        assert_eq!(header.version, 3);
        assert_eq!(header.size, 1024 * 1024 * 1024);
        assert_eq!(header.cluster_bits, 16);

        let _ = fs::remove_file(&path);
    }
}
