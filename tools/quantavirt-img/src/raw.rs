// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// Copyright (c) 2024 Dyber, Inc.

//! Raw disk image format support.

#![allow(dead_code)]

use std::fs::{self, File};
use std::io::{Seek, SeekFrom, Write};
use std::path::Path;

use anyhow::{Context, Result};

/// Create a new sparse raw disk image of the given size.
///
/// On most filesystems this will be a sparse file (no actual disk
/// space consumed until data is written).
pub fn create(path: &Path, size: u64) -> Result<()> {
    let mut file = File::create(path)
        .with_context(|| format!("Failed to create {}", path.display()))?;

    // Seek to size-1 and write a single zero byte to set the file size
    // without allocating all the intervening space.
    if size > 0 {
        file.seek(SeekFrom::Start(size - 1))?;
        file.write_all(&[0])?;
    }

    file.flush()?;
    Ok(())
}

/// Display information about a raw disk image.
pub fn info(path: &Path) -> Result<()> {
    let meta = fs::metadata(path)
        .with_context(|| format!("Failed to stat {}", path.display()))?;

    let size = meta.len();

    println!("Image: {}", path.display());
    println!("Format: raw");
    println!("Virtual size: {} ({} bytes)", format_size(size), size);
    println!("Disk usage: {} ({} bytes)", format_size(size), size);

    Ok(())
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
