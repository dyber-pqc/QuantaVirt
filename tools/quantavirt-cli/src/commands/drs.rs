//! DRS (Distributed Resource Scheduler) management commands.

use anyhow::{Context, Result};
use clap::Subcommand;
use colored::Colorize;
use serde::{Deserialize, Serialize};
use tabled::{Table, Tabled};

use super::{print_demo_warning, CliContext, OutputFormat};

#[derive(Debug, Serialize, Deserialize)]
pub struct DrsConfig {
    pub mode: String,
    pub threshold: f64,
    pub max_migrations_per_cycle: i64,
    pub interval_secs: i64,
    pub enabled: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct DrsRecommendation {
    pub id: String,
    pub vm_id: String,
    pub src_host_id: String,
    pub dst_host_id: String,
    pub benefit: f64,
    pub state: String,
    pub reason: Option<String>,
}

#[derive(Tabled)]
struct RecRow {
    #[tabled(rename = "ID")]
    id: String,
    #[tabled(rename = "VM")]
    vm_id: String,
    #[tabled(rename = "FROM")]
    src: String,
    #[tabled(rename = "TO")]
    dst: String,
    #[tabled(rename = "BENEFIT")]
    benefit: String,
    #[tabled(rename = "STATE")]
    state: String,
}

#[derive(Subcommand)]
pub enum DrsCommands {
    /// Display DRS status and configuration
    Status,
    /// List pending migration recommendations
    Recommendations,
    /// Trigger a DRS evaluation now
    Run,
}

pub async fn handle(cmd: DrsCommands, ctx: &CliContext) -> Result<()> {
    match cmd {
        DrsCommands::Status => handle_status(ctx).await,
        DrsCommands::Recommendations => handle_recs(ctx).await,
        DrsCommands::Run => handle_run(ctx).await,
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
    let url = format!("{}/api/v1/drs/status", base);

    let config: DrsConfig = match http_client().get(&url).send().await {
        Ok(resp) => resp.json().await.context("Failed to parse DRS status")?,
        Err(_) => {
            print_demo_warning();
            DrsConfig {
                mode: "manual".into(),
                threshold: 1.0,
                max_migrations_per_cycle: 2,
                interval_secs: 300,
                enabled: false,
            }
        }
    };

    match ctx.format {
        OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&config)?),
        OutputFormat::Table => {
            println!("{}", "DRS Configuration".bold().underline());
            println!();
            println!(
                "  Enabled:           {}",
                if config.enabled {
                    "Yes".green()
                } else {
                    "No".yellow()
                }
            );
            println!("  Mode:              {}", config.mode);
            println!("  Threshold:         {} StdDev", config.threshold);
            println!(
                "  Max Migrations:    {}/cycle",
                config.max_migrations_per_cycle
            );
            println!("  Interval:          {}s", config.interval_secs);
        }
    }
    Ok(())
}

async fn handle_recs(ctx: &CliContext) -> Result<()> {
    let base = center_url(ctx);
    let url = format!("{}/api/v1/drs/recommendations", base);

    let recs: Vec<DrsRecommendation> = match http_client().get(&url).send().await {
        Ok(resp) => resp
            .json()
            .await
            .context("Failed to parse recommendations")?,
        Err(_) => {
            print_demo_warning();
            vec![]
        }
    };

    match ctx.format {
        OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&recs)?),
        OutputFormat::Table => {
            if recs.is_empty() {
                println!("No pending DRS recommendations.");
                return Ok(());
            }
            let rows: Vec<RecRow> = recs
                .iter()
                .map(|r| RecRow {
                    id: r.id[..8.min(r.id.len())].into(),
                    vm_id: r.vm_id[..8.min(r.vm_id.len())].into(),
                    src: r.src_host_id[..8.min(r.src_host_id.len())].into(),
                    dst: r.dst_host_id[..8.min(r.dst_host_id.len())].into(),
                    benefit: format!("{:.1}", r.benefit),
                    state: r.state.clone(),
                })
                .collect();
            println!("{}", Table::new(&rows));
        }
    }
    Ok(())
}

async fn handle_run(ctx: &CliContext) -> Result<()> {
    let base = center_url(ctx);
    let url = format!("{}/api/v1/drs/run", base);

    match http_client().post(&url).send().await {
        Ok(resp) => {
            let body: serde_json::Value = resp
                .json()
                .await
                .context("Failed to parse DRS run result")?;
            match ctx.format {
                OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&body)?),
                OutputFormat::Table => {
                    println!("{}", "DRS evaluation triggered.".green());
                    if let Some(recs) = body.get("recommendations_generated") {
                        println!("  Recommendations generated: {}", recs);
                    }
                }
            }
        }
        Err(_) => {
            print_demo_warning();
            println!("{}", "DRS evaluation completed (demo).".green());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drs_config_deserializes() {
        let json = r#"{"mode":"manual","threshold":1.0,"max_migrations_per_cycle":2,"interval_secs":300,"enabled":false}"#;
        let config: DrsConfig = serde_json::from_str(json).unwrap();
        assert_eq!(config.mode, "manual");
        assert!(!config.enabled);
    }
}
