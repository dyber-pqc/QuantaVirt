//! Post-quantum cryptographic operations for QuantaVirt CLI.
//!
//! Manages the QUAC100 hardware accelerator, key generation for NIST PQC
//! algorithms (ML-KEM, ML-DSA), benchmark execution, key listing/deletion,
//! and signature verification.

use anyhow::{Context, Result};
use clap::Subcommand;
use colored::Colorize;
use serde::{Deserialize, Serialize};
use tabled::{Table, Tabled};

use super::{print_demo_warning, print_error, print_success, ApiClient, CliContext, OutputFormat};

// ---------------------------------------------------------------------------
// Data models
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, Deserialize)]
pub struct Quac100Status {
    pub present: bool,
    pub firmware_version: String,
    pub temperature_c: f32,
    pub utilization_pct: f32,
    pub supported_algorithms: Vec<String>,
    pub operations_total: u64,
    pub errors_total: u64,
}

#[derive(Debug, Tabled, Serialize, Deserialize)]
pub struct KeyEntry {
    #[tabled(rename = "NAME")]
    pub name: String,
    #[tabled(rename = "ALGORITHM")]
    pub algorithm: String,
    #[tabled(rename = "CREATED")]
    pub created_at: String,
    #[tabled(rename = "SIZE (bytes)")]
    pub size_bytes: u64,
    #[tabled(rename = "TYPE")]
    pub key_type: String,
}

#[derive(Debug, Serialize)]
pub struct KeygenRequest {
    pub algorithm: String,
    pub name: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct KeygenResult {
    pub name: String,
    pub algorithm: String,
    pub public_key_size: u64,
    pub secret_key_size: u64,
    pub generation_time_ms: f64,
}

#[derive(Debug, Tabled, Serialize, Deserialize)]
pub struct BenchmarkResult {
    #[tabled(rename = "ALGORITHM")]
    pub algorithm: String,
    #[tabled(rename = "OPERATION")]
    pub operation: String,
    #[tabled(rename = "OPS/SEC")]
    pub ops_per_sec: f64,
    #[tabled(rename = "AVG LATENCY")]
    pub avg_latency_us: f64,
    #[tabled(rename = "P99 LATENCY")]
    pub p99_latency_us: f64,
}

#[derive(Debug, Serialize)]
pub struct VerifyRequest {
    pub key_name: String,
    pub file_path: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct VerifyResult {
    pub valid: bool,
    pub algorithm: String,
    pub key_name: String,
    pub verification_time_ms: f64,
}

// ---------------------------------------------------------------------------
// CLI subcommands
// ---------------------------------------------------------------------------

#[derive(Subcommand)]
pub enum CryptoCommands {
    /// Show QUAC100 accelerator status and supported algorithms
    Status,

    /// Generate a post-quantum cryptographic key pair
    Keygen {
        /// Algorithm (ml-kem-512, ml-kem-768, ml-kem-1024, ml-dsa-44, ml-dsa-65, ml-dsa-87)
        #[arg(long)]
        algo: String,

        /// Optional key name (auto-generated if omitted)
        #[arg(long)]
        name: Option<String>,
    },

    /// Run PQC performance benchmarks
    Benchmark {
        /// Specific algorithm to benchmark (all algorithms if omitted)
        #[arg(long)]
        algo: Option<String>,
    },

    /// Key management subcommands
    Keys {
        #[command(subcommand)]
        action: KeysCommands,
    },

    /// Verify a cryptographic signature
    Verify {
        /// Key name to use for verification
        #[arg(long)]
        key: String,

        /// Path to the file containing the signature
        #[arg(long)]
        file: String,
    },
}

#[derive(Subcommand)]
pub enum KeysCommands {
    /// List all stored keys
    List,

    /// Delete a stored key
    Delete {
        /// Key name
        name: String,
    },
}

// ---------------------------------------------------------------------------
// Handler
// ---------------------------------------------------------------------------

pub async fn handle(cmd: CryptoCommands, ctx: &CliContext) -> Result<()> {
    let client = ApiClient::new(&ctx.api_url);
    let reachable = client.is_reachable().await;

    match cmd {
        CryptoCommands::Status => handle_status(ctx, &client, reachable).await,
        CryptoCommands::Keygen { algo, name } => {
            handle_keygen(ctx, &client, reachable, &algo, name.as_deref()).await
        }
        CryptoCommands::Benchmark { algo } => {
            handle_benchmark(ctx, &client, reachable, algo.as_deref()).await
        }
        CryptoCommands::Keys { action } => match action {
            KeysCommands::List => handle_keys_list(ctx, &client, reachable).await,
            KeysCommands::Delete { name } => {
                handle_keys_delete(ctx, &client, reachable, &name).await
            }
        },
        CryptoCommands::Verify { key, file } => {
            handle_verify(ctx, &client, reachable, &key, &file).await
        }
    }
}

// ---------------------------------------------------------------------------
// Subcommand implementations
// ---------------------------------------------------------------------------

async fn handle_status(ctx: &CliContext, client: &ApiClient, reachable: bool) -> Result<()> {
    let status: Quac100Status = if reachable {
        let resp = client
            .get::<Quac100Status>("/api/v1/crypto/status")
            .await
            .context("Failed to get QUAC100 status")?;
        resp.data
            .ok_or_else(|| anyhow::anyhow!("No status data returned"))?
    } else {
        print_demo_warning();
        demo_quac100_status()
    };

    match ctx.format {
        OutputFormat::Json => {
            println!("{}", serde_json::to_string_pretty(&status)?);
        }
        OutputFormat::Table => {
            println!("{}", "QUAC100 Accelerator Status".bold().underline());
            println!(
                "  Present:           {}",
                if status.present {
                    "Yes".green()
                } else {
                    "No".red()
                }
            );
            println!("  Firmware:          {}", status.firmware_version);
            println!("  Temperature:       {:.1} C", status.temperature_c);
            println!("  Utilization:       {:.1}%", status.utilization_pct);
            println!("  Total Operations:  {}", status.operations_total);
            println!("  Total Errors:      {}", status.errors_total);
            println!("\n  {}", "Supported Algorithms:".bold());
            for algo in &status.supported_algorithms {
                println!("    - {}", algo);
            }
        }
    }
    Ok(())
}

async fn handle_keygen(
    ctx: &CliContext,
    client: &ApiClient,
    reachable: bool,
    algo: &str,
    name: Option<&str>,
) -> Result<()> {
    validate_algorithm(algo)?;

    let result: KeygenResult = if reachable {
        let req = KeygenRequest {
            algorithm: algo.to_string(),
            name: name.map(String::from),
        };
        let resp = client
            .post::<_, KeygenResult>("/api/v1/crypto/keygen", &req)
            .await
            .context("Failed to generate key")?;
        resp.data
            .ok_or_else(|| anyhow::anyhow!("No keygen result returned"))?
    } else {
        print_demo_warning();
        demo_keygen_result(algo, name)
    };

    match ctx.format {
        OutputFormat::Json => {
            println!("{}", serde_json::to_string_pretty(&result)?);
        }
        OutputFormat::Table => {
            print_success("Key pair generated successfully");
            println!("  Name:             {}", result.name.bold());
            println!("  Algorithm:        {}", result.algorithm);
            println!("  Public key size:  {} bytes", result.public_key_size);
            println!("  Secret key size:  {} bytes", result.secret_key_size);
            println!("  Generation time:  {:.2} ms", result.generation_time_ms);
        }
    }
    Ok(())
}

async fn handle_benchmark(
    ctx: &CliContext,
    client: &ApiClient,
    reachable: bool,
    algo: Option<&str>,
) -> Result<()> {
    if let Some(a) = algo {
        validate_algorithm(a)?;
    }

    println!(
        "{}",
        "Running PQC benchmarks... this may take a moment.".cyan()
    );

    let results: Vec<BenchmarkResult> = if reachable {
        let path = match algo {
            Some(a) => format!("/api/v1/crypto/benchmark?algo={}", a),
            None => "/api/v1/crypto/benchmark".to_string(),
        };
        let resp = client
            .get::<Vec<BenchmarkResult>>(&path)
            .await
            .context("Failed to run benchmarks")?;
        resp.data.unwrap_or_default()
    } else {
        print_demo_warning();
        demo_benchmark_results(algo)
    };

    match ctx.format {
        OutputFormat::Json => {
            println!("{}", serde_json::to_string_pretty(&results)?);
        }
        OutputFormat::Table => {
            if results.is_empty() {
                println!("No benchmark results available.");
            } else {
                let table = Table::new(&results).to_string();
                println!("\n{}", table);
            }
        }
    }
    Ok(())
}

async fn handle_keys_list(ctx: &CliContext, client: &ApiClient, reachable: bool) -> Result<()> {
    let keys: Vec<KeyEntry> = if reachable {
        let resp = client
            .get::<Vec<KeyEntry>>("/api/v1/crypto/keys")
            .await
            .context("Failed to list keys")?;
        resp.data.unwrap_or_default()
    } else {
        print_demo_warning();
        demo_keys_list()
    };

    match ctx.format {
        OutputFormat::Json => {
            println!("{}", serde_json::to_string_pretty(&keys)?);
        }
        OutputFormat::Table => {
            if keys.is_empty() {
                println!("No keys stored.");
            } else {
                let table = Table::new(&keys).to_string();
                println!("{}", table);
                println!("\n{} key(s) total", keys.len());
            }
        }
    }
    Ok(())
}

async fn handle_keys_delete(
    _ctx: &CliContext,
    client: &ApiClient,
    reachable: bool,
    name: &str,
) -> Result<()> {
    if reachable {
        let resp = client
            .delete::<serde_json::Value>(&format!("/api/v1/crypto/keys/{}", name))
            .await
            .context("Failed to delete key")?;

        if resp.success {
            print_success(&format!("Key '{}' deleted", name));
        } else {
            print_error(&format!(
                "Failed to delete key '{}': {}",
                name,
                resp.error.unwrap_or_else(|| "unknown error".into())
            ));
        }
    } else {
        print_demo_warning();
        print_success(&format!("Key '{}' deleted (demo)", name));
    }
    Ok(())
}

async fn handle_verify(
    ctx: &CliContext,
    client: &ApiClient,
    reachable: bool,
    key: &str,
    file: &str,
) -> Result<()> {
    let result: VerifyResult = if reachable {
        let req = VerifyRequest {
            key_name: key.to_string(),
            file_path: file.to_string(),
        };
        let resp = client
            .post::<_, VerifyResult>("/api/v1/crypto/verify", &req)
            .await
            .context("Failed to verify signature")?;
        resp.data
            .ok_or_else(|| anyhow::anyhow!("No verification result returned"))?
    } else {
        print_demo_warning();
        VerifyResult {
            valid: true,
            algorithm: "ml-dsa-65".into(),
            key_name: key.to_string(),
            verification_time_ms: 0.42,
        }
    };

    match ctx.format {
        OutputFormat::Json => {
            println!("{}", serde_json::to_string_pretty(&result)?);
        }
        OutputFormat::Table => {
            if result.valid {
                println!(
                    "{} Signature is {} ({})",
                    "VALID".green().bold(),
                    "valid".green(),
                    result.algorithm
                );
            } else {
                println!(
                    "{} Signature is {} ({})",
                    "INVALID".red().bold(),
                    "invalid".red(),
                    result.algorithm
                );
            }
            println!("  Key:               {}", result.key_name);
            println!("  Verification time: {:.2} ms", result.verification_time_ms);
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

const SUPPORTED_ALGORITHMS: &[&str] = &[
    "ml-kem-512",
    "ml-kem-768",
    "ml-kem-1024",
    "ml-dsa-44",
    "ml-dsa-65",
    "ml-dsa-87",
];

fn validate_algorithm(algo: &str) -> Result<()> {
    if !SUPPORTED_ALGORITHMS.contains(&algo) {
        anyhow::bail!(
            "Unsupported algorithm '{}'. Supported: {}",
            algo,
            SUPPORTED_ALGORITHMS.join(", ")
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Demo / mock data
// ---------------------------------------------------------------------------

fn demo_quac100_status() -> Quac100Status {
    Quac100Status {
        present: true,
        firmware_version: "2.4.1-pqc".into(),
        temperature_c: 42.5,
        utilization_pct: 12.3,
        supported_algorithms: SUPPORTED_ALGORITHMS.iter().map(|s| s.to_string()).collect(),
        operations_total: 1_284_093,
        errors_total: 0,
    }
}

fn demo_keygen_result(algo: &str, name: Option<&str>) -> KeygenResult {
    let key_name = name
        .map(String::from)
        .unwrap_or_else(|| format!("{}-{}", algo, &uuid::Uuid::new_v4().to_string()[..8]));

    let (pk_size, sk_size, gen_time) = match algo {
        "ml-kem-512" => (800, 1632, 0.15),
        "ml-kem-768" => (1184, 2400, 0.22),
        "ml-kem-1024" => (1568, 3168, 0.31),
        "ml-dsa-44" => (1312, 2560, 0.18),
        "ml-dsa-65" => (1952, 4032, 0.28),
        "ml-dsa-87" => (2592, 4896, 0.39),
        _ => (0, 0, 0.0),
    };

    KeygenResult {
        name: key_name,
        algorithm: algo.to_string(),
        public_key_size: pk_size,
        secret_key_size: sk_size,
        generation_time_ms: gen_time,
    }
}

fn demo_benchmark_results(algo: Option<&str>) -> Vec<BenchmarkResult> {
    let all = vec![
        BenchmarkResult {
            algorithm: "ml-kem-768".into(),
            operation: "keygen".into(),
            ops_per_sec: 45_200.0,
            avg_latency_us: 22.1,
            p99_latency_us: 35.8,
        },
        BenchmarkResult {
            algorithm: "ml-kem-768".into(),
            operation: "encapsulate".into(),
            ops_per_sec: 38_400.0,
            avg_latency_us: 26.0,
            p99_latency_us: 41.2,
        },
        BenchmarkResult {
            algorithm: "ml-kem-768".into(),
            operation: "decapsulate".into(),
            ops_per_sec: 36_100.0,
            avg_latency_us: 27.7,
            p99_latency_us: 44.5,
        },
        BenchmarkResult {
            algorithm: "ml-dsa-65".into(),
            operation: "keygen".into(),
            ops_per_sec: 28_600.0,
            avg_latency_us: 34.9,
            p99_latency_us: 52.3,
        },
        BenchmarkResult {
            algorithm: "ml-dsa-65".into(),
            operation: "sign".into(),
            ops_per_sec: 12_800.0,
            avg_latency_us: 78.1,
            p99_latency_us: 112.0,
        },
        BenchmarkResult {
            algorithm: "ml-dsa-65".into(),
            operation: "verify".into(),
            ops_per_sec: 31_400.0,
            avg_latency_us: 31.8,
            p99_latency_us: 48.6,
        },
    ];

    match algo {
        Some(a) => all.into_iter().filter(|b| b.algorithm == a).collect(),
        None => all,
    }
}

fn demo_keys_list() -> Vec<KeyEntry> {
    vec![
        KeyEntry {
            name: "vm-attestation-key".into(),
            algorithm: "ml-dsa-65".into(),
            created_at: "2025-12-10T14:00:00Z".into(),
            size_bytes: 4032,
            key_type: "signing".into(),
        },
        KeyEntry {
            name: "transport-key-01".into(),
            algorithm: "ml-kem-768".into(),
            created_at: "2025-12-12T09:30:00Z".into(),
            size_bytes: 2400,
            key_type: "kem".into(),
        },
        KeyEntry {
            name: "disk-encryption-key".into(),
            algorithm: "ml-kem-1024".into(),
            created_at: "2025-12-15T16:45:00Z".into(),
            size_bytes: 3168,
            key_type: "kem".into(),
        },
    ]
}
