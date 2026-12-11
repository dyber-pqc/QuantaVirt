// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// Copyright (c) 2024 Dyber, Inc.

//! QuantaVirt Key Management Tool
//!
//! Manages post-quantum cryptographic keys for the QuantaVirt hypervisor.
//! Supports ML-KEM (key encapsulation) and ML-DSA (digital signatures).

mod formats;
mod keystore;
mod pqc_ops;
mod wrap_secret;

use std::fs;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};

use keystore::Keystore;
use pqc_ops::Algorithm;

#[derive(Parser)]
#[command(name = "quantavirt-keytool")]
#[command(about = "QuantaVirt PQC Key Management Tool")]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate a new PQC key pair
    Generate {
        /// Algorithm: ml-kem-768, ml-kem-1024, ml-dsa-65, ml-dsa-87
        algorithm: String,

        /// Optional output file for the public key in PEM format
        #[arg(short, long)]
        output: Option<String>,

        /// Validity period in days (default: 365)
        #[arg(short, long, default_value = "365")]
        validity: u64,
    },

    /// List all keys in the keystore
    List,

    /// Verify a detached signature against a file
    Verify {
        /// Key ID (or unique prefix) to use for verification
        #[arg(short, long)]
        key: String,

        /// Path to the signature file
        signature: String,

        /// Path to the data file that was signed
        data: String,
    },

    /// Inspect a key (show metadata and PEM-encoded public key)
    Inspect {
        /// Key ID (or unique prefix)
        key_id: String,
    },

    /// Seal a secret, such as a VM disk passphrase, to a host's ML-KEM-768
    /// disk key. Prints the wrapped secret in base64: the `wrapped_disk_key`
    /// of a VM registered on that host's agent, which QuantaVirt QEMU opens
    /// with its secret_mlkem object.
    WrapSecret {
        /// The host's public key: the JSON from the agent's
        /// GET /api/v1/host/disk-key, or the base64 key alone, in a file
        /// ("-" for stdin)
        #[arg(long)]
        public_key: String,

        /// What to bind the secret to: the VM's id. It only opens for a VM
        /// with this id.
        #[arg(long)]
        context: String,

        /// File holding the secret, used byte for byte (default: generate
        /// 32 random bytes and write them, base64 encoded, to --save-secret)
        #[arg(long)]
        secret_file: Option<String>,

        /// With no --secret-file: where to write the generated secret
        /// (created with mode 0600; it must not exist)
        #[arg(long)]
        save_secret: Option<String>,

        /// Refuse unless the public key has this SHA-256 (hex)
        #[arg(long)]
        fingerprint: Option<String>,
    },

    /// Rotate a key (generate a replacement linked to the old key)
    Rotate {
        /// Key ID (or unique prefix) to rotate
        key_id: String,

        /// Validity period in days for the new key (default: 365)
        #[arg(short, long, default_value = "365")]
        validity: u64,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    if let Commands::WrapSecret {
        public_key,
        context,
        secret_file,
        save_secret,
        fingerprint,
    } = &cli.command
    {
        let wrapped = wrap_secret::run(
            public_key,
            context,
            secret_file.as_deref(),
            save_secret.as_deref(),
            fingerprint.as_deref(),
        )?;
        println!("{}", wrapped);
        return Ok(());
    }
    let keystore = Keystore::open_default()?;

    match cli.command {
        Commands::Generate {
            algorithm,
            output,
            validity,
        } => {
            let alg = Algorithm::from_str_name(&algorithm)?;
            let meta = keystore.generate(alg, validity)?;

            println!("Generated {} key pair", meta.algorithm);
            println!("  Key ID:      {}", meta.id);
            println!("  Fingerprint: {}", meta.fingerprint);
            println!("  Public key:  {} bytes", meta.public_key_size);
            println!("  Secret key:  {} bytes", meta.secret_key_size);
            println!(
                "  Created:     {}",
                meta.created_at.format("%Y-%m-%d %H:%M:%S UTC")
            );
            println!(
                "  Expires:     {}",
                meta.expires_at.format("%Y-%m-%d %H:%M:%S UTC")
            );

            if let Some(path) = output {
                let pk_bytes = keystore.read_public_key(&meta.id)?;
                let pem = formats::encode_pem(alg, formats::KeyType::PublicKey, &pk_bytes);
                fs::write(&path, pem).with_context(|| format!("Failed to write {}", path))?;
                println!("  Public key written to: {}", path);
            }
        }

        Commands::List => {
            let keys = keystore.list()?;
            if keys.is_empty() {
                println!("No keys in keystore. Use 'generate' to create one.");
                return Ok(());
            }

            println!(
                "{:<38} {:<14} {:<24} {:<24} FINGERPRINT",
                "KEY ID", "ALGORITHM", "CREATED", "EXPIRES"
            );
            println!("{}", "-".repeat(120));
            for key in &keys {
                let expired = key.expires_at < chrono::Utc::now();
                let status = if expired { " [EXPIRED]" } else { "" };
                println!(
                    "{:<38} {:<14} {:<24} {:<24} {}{}",
                    key.id,
                    key.algorithm,
                    key.created_at.format("%Y-%m-%d %H:%M:%S"),
                    key.expires_at.format("%Y-%m-%d %H:%M:%S"),
                    key.fingerprint,
                    status,
                );
            }
            println!("\nTotal: {} key(s)", keys.len());
        }

        Commands::Verify {
            key,
            signature,
            data,
        } => {
            let sig_bytes = fs::read(&signature)
                .with_context(|| format!("Failed to read signature file '{}'", signature))?;
            let msg_bytes =
                fs::read(&data).with_context(|| format!("Failed to read data file '{}'", data))?;

            match keystore.verify_signature(&key, &sig_bytes, &msg_bytes)? {
                true => {
                    println!("Signature verification: PASSED");
                    println!("  The signature is valid for the given data.");
                }
                false => {
                    println!("Signature verification: FAILED");
                    println!("  The signature does NOT match the data.");
                    std::process::exit(1);
                }
            }
        }

        Commands::Inspect { key_id } => {
            let (meta, pem) = keystore.inspect(&key_id)?;

            println!("Key Details:");
            println!("  Key ID:       {}", meta.id);
            println!("  Algorithm:    {}", meta.algorithm);
            println!("  Fingerprint:  {}", meta.fingerprint);
            println!("  Public key:   {} bytes", meta.public_key_size);
            println!("  Secret key:   {} bytes", meta.secret_key_size);
            println!(
                "  Created:      {}",
                meta.created_at.format("%Y-%m-%d %H:%M:%S UTC")
            );
            println!(
                "  Expires:      {}",
                meta.expires_at.format("%Y-%m-%d %H:%M:%S UTC")
            );

            if let Some(ref from) = meta.rotated_from {
                println!("  Rotated from: {}", from);
            }

            let expired = meta.expires_at < chrono::Utc::now();
            if expired {
                println!("  Status:       EXPIRED");
            } else {
                println!("  Status:       Active");
            }

            println!("\n{}", pem);
        }

        Commands::WrapSecret { .. } => unreachable!("handled above"),

        Commands::Rotate { key_id, validity } => {
            let (old, new) = keystore.rotate(&key_id, validity)?;

            println!("Key rotated successfully!");
            println!("  Old key: {} ({})", old.id, old.algorithm);
            println!("  New key: {} ({})", new.id, new.algorithm);
            println!("  New fingerprint: {}", new.fingerprint);
            println!(
                "  New expiry:      {}",
                new.expires_at.format("%Y-%m-%d %H:%M:%S UTC")
            );
        }
    }

    Ok(())
}
