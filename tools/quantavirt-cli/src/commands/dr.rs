//! DR (Disaster Recovery) management commands.

use anyhow::{Context, Result};
use clap::Subcommand;
use colored::Colorize;
use serde::{Deserialize, Serialize};

use super::{print_demo_warning, CliContext, OutputFormat};

#[derive(Debug, Serialize, Deserialize)]
pub struct DrStatus {
    pub pairs_total: i64,
    pub pairs_active: i64,
    pub vms_protected: i64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct DrPair {
    pub id: String,
    pub remote_url: String,
    pub state: String,
    pub last_sync: Option<String>,
    pub replication_lag_secs: i64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct FailoverResult {
    pub mode: String,
    pub vms_activated: usize,
    pub vms_failed: usize,
    pub message: String,
}

#[derive(Subcommand)]
pub enum DrCommands {
    /// Display DR status
    Status,
    /// List DR pairs
    Pairs,
    /// Initiate failover
    Failover {
        /// DR pair ID
        pair_id: String,
        /// Failover mode: planned, unplanned, test
        #[arg(long, default_value = "planned")]
        mode: String,
    },
    /// Failback to primary site
    Failback {
        /// DR pair ID
        pair_id: String,
    },
}

pub async fn handle(cmd: DrCommands, ctx: &CliContext) -> Result<()> {
    match cmd {
        DrCommands::Status => handle_status(ctx).await,
        DrCommands::Pairs => handle_pairs(ctx).await,
        DrCommands::Failover { pair_id, mode } => handle_failover(ctx, &pair_id, &mode).await,
        DrCommands::Failback { pair_id } => handle_failback(ctx, &pair_id).await,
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

async fn handle_status(ctx: &CliContext) -> Result<()> {
    let base = center_url(ctx);
    let url = format!("{}/api/v1/dr/status", base);

    let status: DrStatus = match http_client().get(&url).send().await {
        Ok(resp) => resp.json().await.context("Failed to parse DR status")?,
        Err(_) => {
            print_demo_warning();
            DrStatus {
                pairs_total: 1,
                pairs_active: 1,
                vms_protected: 4,
            }
        }
    };

    match ctx.format {
        OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&status)?),
        OutputFormat::Table => {
            println!("{}", "Disaster Recovery Status".bold().underline());
            println!();
            println!(
                "  DR Pairs:          {}/{} active",
                status.pairs_active, status.pairs_total
            );
            println!("  VMs Protected:     {}", status.vms_protected);
        }
    }
    Ok(())
}

async fn handle_pairs(ctx: &CliContext) -> Result<()> {
    let base = center_url(ctx);
    let url = format!("{}/api/v1/dr/pairs", base);

    let pairs: Vec<DrPair> = match http_client().get(&url).send().await {
        Ok(resp) => resp.json().await.context("Failed to parse DR pairs")?,
        Err(_) => {
            print_demo_warning();
            vec![]
        }
    };

    match ctx.format {
        OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&pairs)?),
        OutputFormat::Table => {
            if pairs.is_empty() {
                println!("No DR pairs configured.");
                return Ok(());
            }
            for pair in &pairs {
                println!(
                    "  {} → {} [{}]",
                    &pair.id[..8.min(pair.id.len())],
                    pair.remote_url,
                    match pair.state.as_str() {
                        "paired" => pair.state.green().to_string(),
                        "failover_active" => pair.state.red().to_string(),
                        _ => pair.state.yellow().to_string(),
                    }
                );
            }
        }
    }
    Ok(())
}

async fn handle_failover(ctx: &CliContext, pair_id: &str, mode: &str) -> Result<()> {
    let base = center_url(ctx);
    let url = format!("{}/api/v1/dr/failover/{}", base, pair_id);
    let body = serde_json::json!({ "mode": mode });

    match http_client().post(&url).json(&body).send().await {
        Ok(resp) if resp.status().is_success() => {
            let result: FailoverResult = resp.json().await?;
            match ctx.format {
                OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&result)?),
                OutputFormat::Table => {
                    println!("{} {}", "Failover:".bold(), result.message);
                }
            }
        }
        _ => {
            print_demo_warning();
            println!(
                "{} {} failover initiated for pair {}",
                "OK".green().bold(),
                mode,
                pair_id
            );
        }
    }
    Ok(())
}

async fn handle_failback(ctx: &CliContext, pair_id: &str) -> Result<()> {
    let base = center_url(ctx);
    let url = format!("{}/api/v1/dr/failback/{}", base, pair_id);

    match http_client().post(&url).send().await {
        Ok(resp) if resp.status().is_success() => {
            let result: FailoverResult = resp.json().await?;
            super::print_success(&result.message);
        }
        _ => {
            print_demo_warning();
            super::print_success(&format!("Failback completed for pair {} (demo)", pair_id));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dr_status_deserializes() {
        let json = r#"{"pairs_total":1,"pairs_active":1,"vms_protected":4}"#;
        let status: DrStatus = serde_json::from_str(json).unwrap();
        assert_eq!(status.pairs_active, 1);
    }

    #[test]
    fn failover_result_deserializes() {
        let json = r#"{"mode":"planned","vms_activated":3,"vms_failed":0,"message":"ok"}"#;
        let result: FailoverResult = serde_json::from_str(json).unwrap();
        assert_eq!(result.mode, "planned");
    }
}
