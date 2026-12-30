//! HA (High Availability) management commands for QuantaCenter.

use anyhow::{Context, Result};
use clap::Subcommand;
use colored::Colorize;
use serde::{Deserialize, Serialize};
use tabled::{Table, Tabled};

use super::{print_demo_warning_for, CliContext, OutputFormat};

#[derive(Debug, Serialize, Deserialize)]
pub struct HaStatus {
    pub enabled: bool,
    pub hosts_protected: i64,
    pub vms_protected: i64,
    pub hosts_faulted: i64,
    #[serde(default)]
    pub hosts_fenced: i64,
    /// Quorum, membership and fencing (QuantaCenter's HA monitor).
    #[serde(default)]
    pub cluster: Option<serde_json::Value>,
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
    /// Set a VM's HA protection: restart it elsewhere if its host fails
    Protect {
        /// VM id
        vm: String,
        /// Restart priority (higher first)
        #[arg(long, default_value_t = 0)]
        priority: i64,
        /// Anti-affinity group: HA VMs of one group never share a host
        /// ("" removes the group)
        #[arg(long)]
        anti_affinity: Option<String>,
        /// Turn HA protection off
        #[arg(long)]
        disable: bool,
    },
    /// Confirm that a faulted host is powered off, so its HA VMs restart
    /// elsewhere (when it cannot be fenced automatically)
    ConfirmFenced {
        /// Host id
        host: String,
    },
}

pub async fn handle(cmd: HaCommands, ctx: &CliContext) -> Result<()> {
    match cmd {
        HaCommands::Status => handle_status(ctx).await,
        HaCommands::Events => handle_events(ctx).await,
        HaCommands::Protect {
            vm,
            priority,
            anti_affinity,
            disable,
        } => {
            let mut body = serde_json::json!({ "enabled": !disable, "priority": priority });
            if let Some(g) = anti_affinity {
                body["anti_affinity_group"] = serde_json::json!(g);
            }
            let p = super::center_call(
                reqwest::Method::PUT,
                &format!("{}/api/v1/ha/vms/{vm}", center_url(ctx)),
                Some(body),
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&p)?);
            Ok(())
        }
        HaCommands::ConfirmFenced { host } => {
            let h = super::center_call(
                reqwest::Method::POST,
                &format!("{}/api/v1/ha/hosts/{host}/confirm-fenced", center_url(ctx)),
                None,
            )
            .await?;
            println!(
                "Host {host} is {}",
                h.get("state").and_then(|s| s.as_str()).unwrap_or("?")
            );
            Ok(())
        }
    }
}

/// HTTP client for QuantaCenter, using the global TLS flags.
fn http_client() -> reqwest::Client {
    crate::tls::client(std::time::Duration::from_secs(10))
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
        Err(e) => {
            print_demo_warning_for(&e);
            HaStatus {
                enabled: true,
                hosts_protected: 3,
                vms_protected: 8,
                hosts_faulted: 0,
                hosts_fenced: 0,
                cluster: None,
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
            println!("  Hosts Fenced:      {}", status.hosts_fenced);
            if let Some(c) = &status.cluster {
                let list = |k: &str| {
                    c.get(k)
                        .and_then(|v| v.as_array())
                        .map(|a| {
                            a.iter()
                                .filter_map(|x| x.as_str())
                                .collect::<Vec<_>>()
                                .join(", ")
                        })
                        .unwrap_or_default()
                };
                println!(
                    "  Quorum:            {}",
                    if c.get("has_quorum").and_then(|v| v.as_bool()) == Some(true) {
                        "yes".green()
                    } else {
                        "NO (fences and restarts nothing)".red()
                    }
                );
                println!("  Members:           {}", list("members"));
                println!("  Reachable:         {}", list("reachable"));
                let unguarded = list("without_watchdog");
                if !unguarded.is_empty() {
                    println!(
                        "  No fence watchdog: {} (start quantavirt-fence-watchdog.service there)",
                        unguarded.red()
                    );
                }
                for f in c
                    .get("fencing")
                    .and_then(|v| v.as_array())
                    .into_iter()
                    .flatten()
                {
                    println!(
                        "  Fencing {}: {} ({} acks of {}){}",
                        f.get("host_id").and_then(|v| v.as_str()).unwrap_or("?"),
                        f.get("method").and_then(|v| v.as_str()).unwrap_or("?"),
                        f.get("acks")
                            .and_then(|v| v.as_array())
                            .map(|a| a.len())
                            .unwrap_or(0),
                        f.get("acks_needed").and_then(|v| v.as_u64()).unwrap_or(0),
                        f.get("blocked")
                            .and_then(|v| v.as_str())
                            .map(|b| format!(" — {b}"))
                            .unwrap_or_default()
                    );
                }
            }
        }
    }
    Ok(())
}

async fn handle_events(ctx: &CliContext) -> Result<()> {
    let base = center_url(ctx);
    let url = format!("{}/api/v1/ha/events", base);

    let events: Vec<HaEvent> = match http_client().get(&url).send().await {
        Ok(resp) => resp.json().await.context("Failed to parse HA events")?,
        Err(e) => {
            print_demo_warning_for(&e);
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
