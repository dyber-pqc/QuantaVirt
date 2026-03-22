// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// Copyright (c) 2024 Dyber, Inc.

//! QuantaVirt Disk Image Tool
//!
//! Create, inspect, convert, and check virtual disk images.
//! Supports QCOW2 (version 3) and raw formats.

mod convert;
mod qcow2;
mod raw;

use std::path::Path;

use anyhow::{bail, Result};
use clap::{Parser, Subcommand, ValueEnum};

#[derive(Parser)]
#[command(name = "quantavirt-img")]
#[command(about = "QuantaVirt Disk Image Tool")]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Create a new disk image
    Create {
        /// Output file path
        path: String,

        /// Virtual size (e.g., 1G, 512M, 10G)
        size: String,

        /// Image format
        #[arg(short, long, value_enum, default_value = "qcow2")]
        format: DiskFormat,
    },

    /// Display information about a disk image
    Info {
        /// Path to the disk image
        path: String,
    },

    /// Convert between image formats
    Convert {
        /// Input image path
        input: String,

        /// Output image path
        output: String,

        /// Output format (auto-detected from extension if omitted)
        #[arg(short, long, value_enum)]
        format: Option<DiskFormat>,
    },

    /// Check a disk image for consistency
    Check {
        /// Path to the disk image
        path: String,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum DiskFormat {
    Qcow2,
    Raw,
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Create { path, size, format } => {
            let bytes = parse_size(&size)?;
            let p = Path::new(&path);

            match format {
                DiskFormat::Qcow2 => {
                    qcow2::create(p, bytes)?;
                    println!("Created QCOW2 image: {} ({})", path, size);
                }
                DiskFormat::Raw => {
                    raw::create(p, bytes)?;
                    println!("Created raw image: {} ({})", path, size);
                }
            }
        }

        Commands::Info { path } => {
            let p = Path::new(&path);
            let fmt = convert::ImageFormat::detect(p)?;
            match fmt {
                convert::ImageFormat::Qcow2 => qcow2::info(p)?,
                convert::ImageFormat::Raw => raw::info(p)?,
            }
        }

        Commands::Convert {
            input,
            output,
            format,
        } => {
            let in_path = Path::new(&input);
            let out_path = Path::new(&output);

            let src_fmt = convert::ImageFormat::detect(in_path)?;
            let dst_fmt = format
                .map(|f| match f {
                    DiskFormat::Qcow2 => convert::ImageFormat::Qcow2,
                    DiskFormat::Raw => convert::ImageFormat::Raw,
                })
                .unwrap_or_else(|| guess_format_from_extension(&output));

            match (src_fmt, dst_fmt) {
                (convert::ImageFormat::Raw, convert::ImageFormat::Qcow2) => {
                    convert::raw_to_qcow2(in_path, out_path)?;
                }
                (convert::ImageFormat::Qcow2, convert::ImageFormat::Raw) => {
                    convert::qcow2_to_raw(in_path, out_path)?;
                }
                (convert::ImageFormat::Raw, convert::ImageFormat::Raw) => {
                    bail!("Source and destination are both raw format — nothing to convert");
                }
                (convert::ImageFormat::Qcow2, convert::ImageFormat::Qcow2) => {
                    bail!("Source and destination are both QCOW2 format — nothing to convert");
                }
            }
        }

        Commands::Check { path } => {
            let p = Path::new(&path);
            let fmt = convert::ImageFormat::detect(p)?;
            match fmt {
                convert::ImageFormat::Qcow2 => qcow2::check(p)?,
                convert::ImageFormat::Raw => {
                    println!("Raw images have no internal structure to check.");
                    println!("File size: {} bytes", std::fs::metadata(p)?.len());
                }
            }
        }
    }

    Ok(())
}

/// Parse a human-readable size string like "1G", "512M", "10240K", "1073741824".
fn parse_size(s: &str) -> Result<u64> {
    let s = s.trim();
    if s.is_empty() {
        bail!("Empty size string");
    }

    let (num_str, multiplier) = match s.as_bytes().last() {
        Some(b'K' | b'k') => (&s[..s.len() - 1], 1024u64),
        Some(b'M' | b'm') => (&s[..s.len() - 1], 1024 * 1024),
        Some(b'G' | b'g') => (&s[..s.len() - 1], 1024 * 1024 * 1024),
        Some(b'T' | b't') => (&s[..s.len() - 1], 1024 * 1024 * 1024 * 1024),
        _ => (s, 1u64),
    };

    let num: u64 = num_str
        .parse()
        .map_err(|_| anyhow::anyhow!("Invalid size: '{}'", s))?;

    num.checked_mul(multiplier)
        .ok_or_else(|| anyhow::anyhow!("Size overflow: '{}'", s))
}

/// Guess the output format from a file extension.
fn guess_format_from_extension(path: &str) -> convert::ImageFormat {
    if path.ends_with(".qcow2") || path.ends_with(".qc2") {
        convert::ImageFormat::Qcow2
    } else {
        convert::ImageFormat::Raw
    }
}
