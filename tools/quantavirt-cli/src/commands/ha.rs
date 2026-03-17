//! HA (High Availability) management commands for QuantaCenter.

use anyhow::{Context, Result};
use clap::Subcommand;
use colored::Colorize;
use serde::{Deserialize, Serialize};
use tabled::{Table, Tabled};

use super::{print_demo_warning, CliContext, OutputFormat};

#[derive(Debug, Serialize, Deserialize)]
pub struct HaStatus {
    pub enabled: bool,
    pub hosts_protected: i64,
    pub vms_protected: i64,
    pub hosts_faulted: i64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct HaEvent {
    pub id: i64,
    pub timestamp: String,
    pub event_type: String,
    pub entity_id: String,
    pub details: String,
}

#[derive(Tabled)]
pub struct HaEventRow {
    #[tabled(rename = "TIME")]
    pub timestamp: String,
    #[tabled(rename = "TYPE")]
    pub event_type: String,
    #[tabled(rename = "ENTITY")]
    pub entity_id: String,
    #[tabled(rename = "DETAILS")]
    pub details: String,
}

#[derive(Subcommand)]
pub enum HaCommands {
    /// Display HA cluster status
    Status,
    /// List recent HA events
    Events,
}

pub async fn handle(cmd: HaCommands, ctx: &CliContext) -> Result<()> {
    match cmd {
        HaCommands::Status => handle_status(ctx).await,
        HaCommands::Events => handle_events(ctx).await,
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
        "https://localhost:8443".to_string()
    } else {
        ctx.api_url.clone()
    }
}

async fn handle_status(ctx: &CliContext) -> Result<()> {
    let base = center_url(ctx);
    let url = format!("{}/api/v1/ha/status", base);

    let status: HaStatus = match http_client().get(&url).send().await {
        Ok(resp) => resp.json().await.context("Failed to parse HA status")?,
        Err(_) => {
            print_demo_warning();
            HaStatus {
                enabled: true,
                hosts_protected: 3,
                vms_protected: 8,
                hosts_faulted: 0,
            }
        }
    };

    match ctx.format {
        OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&status)?),
        OutputFormat::Table => {
            println!("{}", "HA Status".bold().underline());
            println!();
            println!(
                "  Enabled:           {}",
                if status.enabled {
                    "Yes".green()
                } else {
                    "No".red()
                }
            );
            println!("  Hosts Protected:   {}", status.hosts_protected);
            println!("  VMs Protected:     {}", status.vms_protected);
            println!(
                "  Hosts Faulted:     {}",
                if status.hosts_faulted > 0 {
                    status.hosts_faulted.to_string().red().to_string()
                } else {
                    "0".green().to_string()
                }
            );
        }
    }
    Ok(())
}

async fn handle_events(ctx: &CliContext) -> Result<()> {
    let base = center_url(ctx);
    let url = format!("{}/api/v1/ha/events", base);

    let events: Vec<HaEvent> = match http_client().get(&url).send().await {
        Ok(resp) => resp.json().await.context("Failed to parse HA events")?,
        Err(_) => {
            print_demo_warning();
            vec![HaEvent {
                id: 1,
                timestamp: "2026-03-11T10:00:00Z".into(),
                event_type: "host_faulted".into(),
                entity_id: "node-03".into(),
                details: "Missed 3 heartbeats".into(),
            }]
        }
    };

    match ctx.format {
        OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&events)?),
        OutputFormat::Table => {
            if events.is_empty() {
                println!("No HA events.");
                return Ok(());
            }
            let rows: Vec<HaEventRow> = events
                .iter()
                .map(|e| HaEventRow {
                    timestamp: e.timestamp.clone(),
                    event_type: e.event_type.clone(),
                    entity_id: e.entity_id.clone(),
                    details: e.details.clone(),
                })
                .collect();
            println!("{}", Table::new(&rows));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ha_status_deserializes() {
        let json = r#"{"enabled":true,"hosts_protected":3,"vms_protected":8,"hosts_faulted":0}"#;
        let status: HaStatus = serde_json::from_str(json).unwrap();
        assert!(status.enabled);
        assert_eq!(status.hosts_protected, 3);
    }

    #[test]
    fn ha_event_deserializes() {
        let json = r#"{"id":1,"timestamp":"2026-03-11T10:00:00Z","event_type":"host_faulted","entity_id":"h1","details":"test"}"#;
        let event: HaEvent = serde_json::from_str(json).unwrap();
        assert_eq!(event.event_type, "host_faulted");
    }
}
