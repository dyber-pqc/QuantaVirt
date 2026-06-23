//! Track A: VADP-compatible backup integration CLI commands (CBT, snapshots).

use anyhow::{Context, Result};
use clap::Subcommand;
use colored::Colorize;
use serde::{Deserialize, Serialize};

use super::{print_demo_warning, print_error, print_success, CliContext};

#[derive(Debug, Serialize, Deserialize)]
pub struct CbtStatus {
    pub vm_id: String,
    pub enabled: bool,
    pub generation: u64,
    pub dirty_blocks: u64,
    pub total_blocks: u64,
    pub block_size: u32,
}

#[derive(Subcommand)]
pub enum BackupCommands {
    /// CBT (Changed Block Tracking) management
    #[command(subcommand)]
    Cbt(CbtCommands),
    /// Create an app-consistent backup snapshot
    Snapshot {
        /// VM ID
        vm_id: String,
    },
}

#[derive(Subcommand)]
pub enum CbtCommands {
    /// Enable CBT tracking on a VM's disks
    Enable {
        /// VM ID
        vm_id: String,
    },
    /// Disable CBT tracking
    Disable {
        /// VM ID
        vm_id: String,
    },
    /// Show CBT status (generation, dirty blocks)
    Status {
        /// VM ID
        vm_id: String,
    },
}

pub async fn handle(cmd: BackupCommands, ctx: &CliContext) -> Result<()> {
    match cmd {
        BackupCommands::Cbt(cbt) => match cbt {
            CbtCommands::Enable { vm_id } => cbt_enable(ctx, &vm_id).await,
            CbtCommands::Disable { vm_id } => cbt_disable(ctx, &vm_id).await,
            CbtCommands::Status { vm_id } => cbt_status(ctx, &vm_id).await,
        },
        BackupCommands::Snapshot { vm_id } => create_snapshot(ctx, &vm_id).await,
    }
}

fn http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .unwrap_or_default()
}

fn center_url(ctx: &CliContext) -> String {
    if ctx.api_url.starts_with("unix://") {
        "https://localhost:8443".to_string()
    } else {
        ctx.api_url.clone()
    }
}

async fn cbt_enable(ctx: &CliContext, vm_id: &str) -> Result<()> {
    let base = center_url(ctx);
    let url = format!("{}/api/v1/backup/vms/{}/cbt/enable", base, vm_id);

    match http_client().post(&url).send().await {
        Ok(resp) if resp.status().is_success() => {
            print_success(&format!("CBT enabled on VM {}", vm_id));
        }
        Ok(resp) => {
            print_error(&format!("Failed to enable CBT: {}", resp.status()));
        }
        Err(_) => {
            print_demo_warning();
            print_success(&format!("CBT enabled on VM {} (demo)", vm_id));
        }
    }
    Ok(())
}

async fn cbt_disable(ctx: &CliContext, vm_id: &str) -> Result<()> {
    let base = center_url(ctx);
    let url = format!("{}/api/v1/backup/vms/{}/cbt/disable", base, vm_id);

    match http_client().delete(&url).send().await {
        Ok(resp) if resp.status().is_success() => {
            print_success(&format!("CBT disabled on VM {}", vm_id));
        }
        Ok(resp) => {
            print_error(&format!("Failed to disable CBT: {}", resp.status()));
        }
        Err(_) => {
            print_demo_warning();
            print_success(&format!("CBT disabled on VM {} (demo)", vm_id));
        }
    }
    Ok(())
}

async fn cbt_status(ctx: &CliContext, vm_id: &str) -> Result<()> {
    let base = center_url(ctx);
    let url = format!("{}/api/v1/backup/vms/{}/cbt/status", base, vm_id);

    let status: CbtStatus = match http_client().get(&url).send().await {
        Ok(resp) => resp.json().await.context("parse CBT status")?,
        Err(_) => {
            print_demo_warning();
            CbtStatus {
                vm_id: vm_id.to_string(),
                enabled: true,
                generation: 3,
                dirty_blocks: 1247,
                total_blocks: 163840,
                block_size: 65536,
            }
        }
    };

    println!("{}", "CBT Status".bold());
    println!("  VM:           {}", status.vm_id);
    println!(
        "  Enabled:      {}",
        if status.enabled {
            "yes".green()
        } else {
            "no".red()
        }
    );
    println!("  Generation:   {}", status.generation);
    println!(
        "  Dirty blocks: {} / {} ({:.1}%)",
        status.dirty_blocks,
        status.total_blocks,
        if status.total_blocks > 0 {
            status.dirty_blocks as f64 / status.total_blocks as f64 * 100.0
        } else {
            0.0
        }
    );
    println!("  Block size:   {} KB", status.block_size / 1024);
    Ok(())
}

async fn create_snapshot(ctx: &CliContext, vm_id: &str) -> Result<()> {
    let base = center_url(ctx);
    let url = format!("{}/api/v1/backup/vms/{}/snapshot", base, vm_id);

    match http_client().post(&url).send().await {
        Ok(resp) if resp.status().is_success() => {
            print_success(&format!("App-consistent snapshot created for VM {}", vm_id));
        }
        Ok(resp) => {
            print_error(&format!("Failed to create snapshot: {}", resp.status()));
        }
        Err(_) => {
            print_demo_warning();
            print_success(&format!("Snapshot created for VM {} (demo)", vm_id));
        }
    }
    Ok(())
}
