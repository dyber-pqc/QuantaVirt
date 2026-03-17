//! SAN (Storage Area Network) management commands.

#![allow(dead_code)]

use anyhow::{Context, Result};
use clap::Subcommand;
use colored::Colorize;
use serde::{Deserialize, Serialize};

use super::{print_demo_warning, CliContext, OutputFormat};

#[derive(Debug, Serialize, Deserialize)]
pub struct SanStatus {
    pub pools_total: i64,
    pub pools_active: i64,
    pub volumes_total: i64,
    pub volumes_healthy: i64,
    pub total_capacity_bytes: i64,
    pub used_bytes: i64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SanPool {
    pub id: String,
    pub name: String,
    pub state: String,
    pub total_bytes: i64,
    pub used_bytes: i64,
    pub created_at: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SanVolume {
    pub id: String,
    pub name: String,
    pub pool_id: String,
    pub size_bytes: i64,
    pub replicas: i64,
    pub state: String,
    pub encryption_enabled: bool,
    pub vm_id: Option<String>,
    pub created_at: String,
}

#[derive(Subcommand)]
pub enum SanCommands {
    /// Display SAN cluster status
    Status,
    /// List storage pools
    Pools,
    /// Create a storage pool
    PoolCreate {
        /// Pool name
        #[arg(long)]
        name: String,
    },
    /// List SAN volumes
    Volumes,
    /// Create a SAN volume
    VolumeCreate {
        /// Volume name
        #[arg(long)]
        name: String,
        /// Pool ID
        #[arg(long)]
        pool: String,
        /// Size (e.g., "100G", "500M")
        #[arg(long)]
        size: String,
        /// Number of replicas
        #[arg(long, default_value_t = 3)]
        replicas: i64,
    },
    /// Attach volume to VM
    VolumeAttach {
        /// Volume ID
        #[arg(long)]
        volume: String,
        /// VM ID
        #[arg(long)]
        vm: String,
    },
    /// Detach volume from VM
    VolumeDetach {
        /// Volume ID
        #[arg(long)]
        volume: String,
    },
}

pub async fn handle(cmd: SanCommands, ctx: &CliContext) -> Result<()> {
    match cmd {
        SanCommands::Status => handle_status(ctx).await,
        SanCommands::Pools => handle_pools(ctx).await,
        SanCommands::PoolCreate { name } => handle_pool_create(ctx, &name).await,
        SanCommands::Volumes => handle_volumes(ctx).await,
        SanCommands::VolumeCreate {
            name,
            pool,
            size,
            replicas,
        } => handle_volume_create(ctx, &name, &pool, &size, replicas).await,
        SanCommands::VolumeAttach { volume, vm } => handle_attach(ctx, &volume, &vm).await,
        SanCommands::VolumeDetach { volume } => handle_detach(ctx, &volume).await,
    }
}

fn http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .unwrap_or_default()
}

fn center_url(ctx: &CliContext) -> String {
    if ctx.api_url.starts_with("unix://") {
        "https://localhost:8443".into()
    } else {
        ctx.api_url.clone()
    }
}

fn parse_size(s: &str) -> i64 {
    let s = s.trim().to_uppercase();
    if let Some(num) = s.strip_suffix('G') {
        num.parse::<i64>().unwrap_or(0) * 1024 * 1024 * 1024
    } else if let Some(num) = s.strip_suffix('M') {
        num.parse::<i64>().unwrap_or(0) * 1024 * 1024
    } else if let Some(num) = s.strip_suffix('T') {
        num.parse::<i64>().unwrap_or(0) * 1024 * 1024 * 1024 * 1024
    } else {
        s.parse::<i64>().unwrap_or(0)
    }
}

fn format_bytes(bytes: i64) -> String {
    if bytes >= 1024 * 1024 * 1024 * 1024 {
        format!(
            "{:.1} TB",
            bytes as f64 / (1024.0 * 1024.0 * 1024.0 * 1024.0)
        )
    } else if bytes >= 1024 * 1024 * 1024 {
        format!("{:.1} GB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    } else if bytes >= 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    } else {
        format!("{} B", bytes)
    }
}

async fn handle_status(ctx: &CliContext) -> Result<()> {
    let base = center_url(ctx);
    let url = format!("{}/api/v1/san/status", base);

    let status: SanStatus = match http_client().get(&url).send().await {
        Ok(resp) => resp.json().await.context("Failed to parse SAN status")?,
        Err(_) => {
            print_demo_warning();
            SanStatus {
                pools_total: 2,
                pools_active: 2,
                volumes_total: 5,
                volumes_healthy: 5,
                total_capacity_bytes: 1099511627776,
                used_bytes: 322122547200,
            }
        }
    };

    match ctx.format {
        OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&status)?),
        OutputFormat::Table => {
            println!("{}", "QuantaSAN Status".bold().underline());
            println!();
            println!(
                "  Pools:       {}/{} active",
                status.pools_active, status.pools_total
            );
            println!(
                "  Volumes:     {}/{} healthy",
                status.volumes_healthy, status.volumes_total
            );
            println!(
                "  Capacity:    {} / {} used",
                format_bytes(status.used_bytes),
                format_bytes(status.total_capacity_bytes)
            );
        }
    }
    Ok(())
}

async fn handle_pools(ctx: &CliContext) -> Result<()> {
    let base = center_url(ctx);
    let url = format!("{}/api/v1/san/pools", base);

    let pools: Vec<SanPool> = match http_client().get(&url).send().await {
        Ok(resp) => resp.json().await.context("Failed to parse pools")?,
        Err(_) => {
            print_demo_warning();
            vec![]
        }
    };

    match ctx.format {
        OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&pools)?),
        OutputFormat::Table => {
            if pools.is_empty() {
                println!("No storage pools.");
                return Ok(());
            }
            println!(
                "{:<36} {:<20} {:<10} {:<12} {:<12}",
                "ID", "NAME", "STATE", "TOTAL", "USED"
            );
            for pool in &pools {
                let state_colored = match pool.state.as_str() {
                    "active" => pool.state.green().to_string(),
                    "degraded" => pool.state.yellow().to_string(),
                    _ => pool.state.red().to_string(),
                };
                println!(
                    "{:<36} {:<20} {:<10} {:<12} {:<12}",
                    &pool.id[..8.min(pool.id.len())],
                    pool.name,
                    state_colored,
                    format_bytes(pool.total_bytes),
                    format_bytes(pool.used_bytes)
                );
            }
        }
    }
    Ok(())
}

async fn handle_pool_create(ctx: &CliContext, name: &str) -> Result<()> {
    let base = center_url(ctx);
    let url = format!("{}/api/v1/san/pools", base);
    let body = serde_json::json!({ "name": name });

    match http_client().post(&url).json(&body).send().await {
        Ok(resp) if resp.status().is_success() => {
            let pool: SanPool = resp.json().await?;
            super::print_success(&format!("Pool '{}' created ({})", pool.name, &pool.id[..8]));
        }
        _ => {
            print_demo_warning();
            super::print_success(&format!("Pool '{}' created (demo)", name));
        }
    }
    Ok(())
}

async fn handle_volumes(ctx: &CliContext) -> Result<()> {
    let base = center_url(ctx);
    let url = format!("{}/api/v1/san/volumes", base);

    let volumes: Vec<SanVolume> = match http_client().get(&url).send().await {
        Ok(resp) => resp.json().await.context("Failed to parse volumes")?,
        Err(_) => {
            print_demo_warning();
            vec![]
        }
    };

    match ctx.format {
        OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&volumes)?),
        OutputFormat::Table => {
            if volumes.is_empty() {
                println!("No SAN volumes.");
                return Ok(());
            }
            println!(
                "{:<36} {:<20} {:<10} {:<10} {:<8} {:<10}",
                "ID", "NAME", "SIZE", "STATE", "REPL", "VM"
            );
            for vol in &volumes {
                println!(
                    "{:<36} {:<20} {:<10} {:<10} {:<8} {:<10}",
                    &vol.id[..8.min(vol.id.len())],
                    vol.name,
                    format_bytes(vol.size_bytes),
                    vol.state,
                    vol.replicas,
                    vol.vm_id
                        .as_deref()
                        .map(|s| &s[..8.min(s.len())])
                        .unwrap_or("-")
                );
            }
        }
    }
    Ok(())
}

async fn handle_volume_create(
    ctx: &CliContext,
    name: &str,
    pool: &str,
    size: &str,
    replicas: i64,
) -> Result<()> {
    let base = center_url(ctx);
    let url = format!("{}/api/v1/san/volumes", base);
    let size_bytes = parse_size(size);
    let body = serde_json::json!({ "name": name, "pool_id": pool, "size_bytes": size_bytes, "replicas": replicas });

    match http_client().post(&url).json(&body).send().await {
        Ok(resp) if resp.status().is_success() => {
            let vol: SanVolume = resp.json().await?;
            super::print_success(&format!(
                "Volume '{}' created ({}, {} replicas)",
                vol.name,
                format_bytes(vol.size_bytes),
                vol.replicas
            ));
        }
        _ => {
            print_demo_warning();
            super::print_success(&format!("Volume '{}' created (demo)", name));
        }
    }
    Ok(())
}

async fn handle_attach(ctx: &CliContext, volume: &str, vm: &str) -> Result<()> {
    let base = center_url(ctx);
    let url = format!("{}/api/v1/san/volumes/{}/attach", base, volume);
    let body = serde_json::json!({ "vm_id": vm });

    match http_client().post(&url).json(&body).send().await {
        Ok(resp) if resp.status().is_success() => {
            super::print_success(&format!("Volume {} attached to VM {}", volume, vm));
        }
        _ => {
            print_demo_warning();
            super::print_success(&format!("Volume {} attached to VM {} (demo)", volume, vm));
        }
    }
    Ok(())
}

async fn handle_detach(ctx: &CliContext, volume: &str) -> Result<()> {
    let base = center_url(ctx);
    let url = format!("{}/api/v1/san/volumes/{}/detach", base, volume);

    match http_client().post(&url).send().await {
        Ok(resp) if resp.status().is_success() => {
            super::print_success(&format!("Volume {} detached", volume));
        }
        _ => {
            print_demo_warning();
            super::print_success(&format!("Volume {} detached (demo)", volume));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn san_status_deserializes() {
        let json = r#"{"pools_total":2,"pools_active":2,"volumes_total":5,"volumes_healthy":5,"total_capacity_bytes":1099511627776,"used_bytes":322122547200}"#;
        let status: SanStatus = serde_json::from_str(json).unwrap();
        assert_eq!(status.pools_total, 2);
    }

    #[test]
    fn parse_size_works() {
        assert_eq!(parse_size("100G"), 107374182400);
        assert_eq!(parse_size("500M"), 524288000);
        assert_eq!(parse_size("1T"), 1099511627776);
    }

    #[test]
    fn format_bytes_works() {
        assert!(format_bytes(107374182400).contains("GB"));
        assert!(format_bytes(1099511627776).contains("TB"));
    }
}
