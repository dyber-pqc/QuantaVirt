//! Track B: QuantaProtect native backup CLI commands.

use anyhow::Result;
use clap::Subcommand;
use colored::Colorize;
use serde::{Deserialize, Serialize};
use tabled::{Table, Tabled};

use super::{print_demo_warning_for, print_error, print_success, CliContext};

#[derive(Debug, Serialize, Deserialize)]
struct BackupTarget {
    id: String,
    name: String,
    target_type: String,
    enabled: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct ProtectionPolicy {
    id: String,
    name: String,
    target_id: String,
    retention_days: i32,
    enabled: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct BackupRecord {
    id: String,
    vm_id: String,
    backup_type: String,
    state: String,
    size_bytes: Option<i64>,
}

#[derive(Tabled)]
struct TargetRow {
    #[tabled(rename = "ID")]
    id: String,
    #[tabled(rename = "NAME")]
    name: String,
    #[tabled(rename = "TYPE")]
    target_type: String,
    #[tabled(rename = "ENABLED")]
    enabled: String,
}

#[derive(Tabled)]
struct BackupRow {
    #[tabled(rename = "ID")]
    id: String,
    #[tabled(rename = "VM")]
    vm_id: String,
    #[tabled(rename = "TYPE")]
    backup_type: String,
    #[tabled(rename = "STATE")]
    state: String,
    #[tabled(rename = "SIZE")]
    size: String,
}

#[derive(Subcommand)]
pub enum ProtectCommands {
    /// Manage backup targets
    #[command(subcommand)]
    Target(TargetCommands),
    /// Manage protection policies
    #[command(subcommand)]
    Policy(PolicyCommands),
    /// Trigger a manual backup
    Run {
        /// VM ID to back up
        vm_id: String,
        /// Target ID (optional, uses policy default)
        #[arg(long)]
        target: Option<String>,
    },
    /// List backups for a VM
    List {
        /// VM ID
        vm_id: String,
    },
    /// Restore from a backup
    Restore {
        /// Backup ID
        backup_id: String,
        /// Target VM ID (optional, creates new)
        #[arg(long)]
        target_vm: Option<String>,
    },
    /// Verify backup integrity
    Verify {
        /// Backup ID
        backup_id: String,
    },
}

#[derive(Subcommand)]
pub enum TargetCommands {
    /// Add a backup target
    Add {
        /// Target name
        name: String,
        /// Target type: 'local' or 's3'
        #[arg(long)]
        target_type: String,
        /// Config JSON (e.g. '{"path":"/backups"}' or '{"bucket":"my-bucket","region":"us-east-1"}')
        #[arg(long)]
        config: String,
    },
    /// List backup targets
    List,
}

#[derive(Subcommand)]
pub enum PolicyCommands {
    /// Create a protection policy
    Create {
        /// Policy name
        name: String,
        /// Target ID
        #[arg(long)]
        target_id: String,
        /// Cron schedule (e.g. "0 2 * * *" for daily at 2am)
        #[arg(long)]
        schedule: Option<String>,
        /// Retention in days
        #[arg(long, default_value = "30")]
        retention_days: i32,
    },
    /// List policies
    List,
}

pub async fn handle(cmd: ProtectCommands, ctx: &CliContext) -> Result<()> {
    match cmd {
        ProtectCommands::Target(t) => match t {
            TargetCommands::Add {
                name,
                target_type,
                config,
            } => target_add(ctx, &name, &target_type, &config).await,
            TargetCommands::List => target_list(ctx).await,
        },
        ProtectCommands::Policy(p) => match p {
            PolicyCommands::Create {
                name,
                target_id,
                schedule,
                retention_days,
            } => policy_create(ctx, &name, &target_id, schedule.as_deref(), retention_days).await,
            PolicyCommands::List => policy_list(ctx).await,
        },
        ProtectCommands::Run { vm_id, target } => run_backup(ctx, &vm_id, target.as_deref()).await,
        ProtectCommands::List { vm_id } => list_backups(ctx, &vm_id).await,
        ProtectCommands::Restore {
            backup_id,
            target_vm,
        } => restore(ctx, &backup_id, target_vm.as_deref()).await,
        ProtectCommands::Verify { backup_id } => verify(ctx, &backup_id).await,
    }
}

/// HTTP client for QuantaCenter, using the global TLS flags.
fn http_client() -> reqwest::Client {
    crate::tls::client(std::time::Duration::from_secs(60))
}

fn center_url(ctx: &CliContext) -> String {
    if ctx.api_url.starts_with("unix://") {
        "https://localhost:8443".to_string()
    } else {
        ctx.api_url.clone()
    }
}

async fn target_add(ctx: &CliContext, name: &str, target_type: &str, config: &str) -> Result<()> {
    let base = center_url(ctx);
    let url = format!("{}/api/v1/protect/targets", base);

    let body = serde_json::json!({
        "name": name,
        "type": target_type,
        "config": serde_json::from_str::<serde_json::Value>(config).unwrap_or(serde_json::Value::String(config.into())),
    });

    match http_client().post(&url).json(&body).send().await {
        Ok(resp) if resp.status().is_success() => {
            print_success(&format!("Backup target '{}' created", name));
        }
        Ok(resp) => print_error(&format!("Failed: {}", resp.status())),
        Err(e) => {
            print_demo_warning_for(&e);
            print_success(&format!("Backup target '{}' created (demo)", name));
        }
    }
    Ok(())
}

async fn target_list(ctx: &CliContext) -> Result<()> {
    let base = center_url(ctx);
    let url = format!("{}/api/v1/protect/targets", base);

    let targets: Vec<BackupTarget> = match http_client().get(&url).send().await {
        Ok(resp) => resp.json().await.unwrap_or_default(),
        Err(e) => {
            print_demo_warning_for(&e);
            vec![
                BackupTarget {
                    id: "tgt-001".into(),
                    name: "local-nfs".into(),
                    target_type: "local".into(),
                    enabled: true,
                },
                BackupTarget {
                    id: "tgt-002".into(),
                    name: "s3-archive".into(),
                    target_type: "s3".into(),
                    enabled: true,
                },
            ]
        }
    };

    let rows: Vec<TargetRow> = targets
        .iter()
        .map(|t| TargetRow {
            id: t.id.clone(),
            name: t.name.clone(),
            target_type: t.target_type.clone(),
            enabled: if t.enabled { "yes".into() } else { "no".into() },
        })
        .collect();

    if rows.is_empty() {
        println!("No backup targets configured.");
    } else {
        println!("{}", Table::new(rows));
    }
    Ok(())
}

async fn policy_create(
    ctx: &CliContext,
    name: &str,
    target_id: &str,
    schedule: Option<&str>,
    retention_days: i32,
) -> Result<()> {
    let base = center_url(ctx);
    let url = format!("{}/api/v1/protect/policies", base);

    let body = serde_json::json!({
        "name": name,
        "target_id": target_id,
        "schedule_cron": schedule,
        "retention_days": retention_days,
    });

    match http_client().post(&url).json(&body).send().await {
        Ok(resp) if resp.status().is_success() => {
            print_success(&format!("Protection policy '{}' created", name));
        }
        Ok(resp) => print_error(&format!("Failed: {}", resp.status())),
        Err(e) => {
            print_demo_warning_for(&e);
            print_success(&format!("Protection policy '{}' created (demo)", name));
        }
    }
    Ok(())
}

async fn policy_list(ctx: &CliContext) -> Result<()> {
    let base = center_url(ctx);
    let url = format!("{}/api/v1/protect/policies", base);

    let policies: Vec<ProtectionPolicy> = match http_client().get(&url).send().await {
        Ok(resp) => resp.json().await.unwrap_or_default(),
        Err(e) => {
            print_demo_warning_for(&e);
            vec![ProtectionPolicy {
                id: "pol-001".into(),
                name: "daily-30d".into(),
                target_id: "tgt-001".into(),
                retention_days: 30,
                enabled: true,
            }]
        }
    };

    for p in &policies {
        println!(
            "{} {} target={} retention={}d {}",
            p.id,
            p.name.bold(),
            p.target_id,
            p.retention_days,
            if p.enabled {
                "enabled".green()
            } else {
                "disabled".red()
            }
        );
    }
    Ok(())
}

async fn run_backup(ctx: &CliContext, vm_id: &str, target: Option<&str>) -> Result<()> {
    let base = center_url(ctx);
    let url = format!("{}/api/v1/protect/jobs", base);

    let body = serde_json::json!({
        "vm_id": vm_id,
        "target_id": target,
    });

    match http_client().post(&url).json(&body).send().await {
        Ok(resp) if resp.status().is_success() || resp.status() == 202 => {
            print_success(&format!("Backup job queued for VM {}", vm_id));
        }
        Ok(resp) => print_error(&format!("Failed: {}", resp.status())),
        Err(e) => {
            print_demo_warning_for(&e);
            print_success(&format!("Backup job queued for VM {} (demo)", vm_id));
        }
    }
    Ok(())
}

async fn list_backups(ctx: &CliContext, vm_id: &str) -> Result<()> {
    let base = center_url(ctx);
    let url = format!("{}/api/v1/protect/vms/{}/backups", base, vm_id);

    let backups: Vec<BackupRecord> = match http_client().get(&url).send().await {
        Ok(resp) => resp.json().await.unwrap_or_default(),
        Err(e) => {
            print_demo_warning_for(&e);
            vec![
                BackupRecord {
                    id: "bk-001".into(),
                    vm_id: vm_id.into(),
                    backup_type: "full".into(),
                    state: "completed".into(),
                    size_bytes: Some(1073741824),
                },
                BackupRecord {
                    id: "bk-002".into(),
                    vm_id: vm_id.into(),
                    backup_type: "incremental".into(),
                    state: "completed".into(),
                    size_bytes: Some(52428800),
                },
            ]
        }
    };

    let rows: Vec<BackupRow> = backups
        .iter()
        .map(|b| BackupRow {
            id: b.id.clone(),
            vm_id: b.vm_id.clone(),
            backup_type: b.backup_type.clone(),
            state: b.state.clone(),
            size: b.size_bytes.map(format_size).unwrap_or_else(|| "-".into()),
        })
        .collect();

    if rows.is_empty() {
        println!("No backups found for VM {}", vm_id);
    } else {
        println!("{}", Table::new(rows));
    }
    Ok(())
}

async fn restore(ctx: &CliContext, backup_id: &str, target_vm: Option<&str>) -> Result<()> {
    let base = center_url(ctx);
    let url = format!("{}/api/v1/protect/restore", base);

    let body = serde_json::json!({
        "backup_id": backup_id,
        "target_vm_id": target_vm,
    });

    match http_client().post(&url).json(&body).send().await {
        Ok(resp) if resp.status().is_success() => {
            let job: serde_json::Value = resp.json().await.unwrap_or_default();
            print_success(&format!(
                "Restore of backup {} onto VM {} started (job {}); follow it with GET /api/v1/protect/restore/{}",
                backup_id,
                job["target_vm_id"].as_str().unwrap_or("?"),
                job["id"].as_str().unwrap_or("?"),
                job["id"].as_str().unwrap_or("?"),
            ));
        }
        Ok(resp) => {
            let status = resp.status();
            let msg: serde_json::Value = resp.json().await.unwrap_or_default();
            print_error(&format!(
                "Restore refused ({}): {}",
                status,
                msg["error"].as_str().unwrap_or("")
            ));
        }
        Err(e) => {
            // Never report a restore that did not happen.
            print_demo_warning_for(&e);
            print_error("Restore not started: QuantaCenter could not be reached");
        }
    }
    Ok(())
}

async fn verify(ctx: &CliContext, backup_id: &str) -> Result<()> {
    let base = center_url(ctx);
    let url = format!("{}/api/v1/protect/backups/{}/verify", base, backup_id);

    match http_client().post(&url).send().await {
        Ok(resp) if resp.status().is_success() => {
            let r: serde_json::Value = resp.json().await.unwrap_or_default();
            if r["valid"].as_bool() == Some(true) {
                print_success(&format!(
                    "Backup {} verified: every layer of its chain matches its checksums",
                    backup_id
                ));
            } else {
                let errors: Vec<&str> = r["errors"]
                    .as_array()
                    .map(|a| a.iter().filter_map(|e| e.as_str()).collect())
                    .unwrap_or_default();
                print_error(&format!(
                    "Backup {} FAILED verification: {}",
                    backup_id,
                    errors.join("; ")
                ));
            }
        }
        Ok(resp) => print_error(&format!("Verification failed: {}", resp.status())),
        Err(e) => {
            // Never report integrity that was not checked.
            print_demo_warning_for(&e);
            print_error("Backup not verified: QuantaCenter could not be reached");
        }
    }
    Ok(())
}

fn format_size(bytes: i64) -> String {
    if bytes >= 1_073_741_824 {
        format!("{:.1} GB", bytes as f64 / 1_073_741_824.0)
    } else if bytes >= 1_048_576 {
        format!("{:.1} MB", bytes as f64 / 1_048_576.0)
    } else if bytes >= 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{} B", bytes)
    }
}
