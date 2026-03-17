//! Guest Agent management commands.

#![allow(dead_code)]

use anyhow::{Context, Result};
use clap::Subcommand;
use colored::Colorize;
use serde::{Deserialize, Serialize};

use super::{print_demo_warning, CliContext, OutputFormat};

#[derive(Debug, Serialize, Deserialize)]
pub struct GuestAgentInfo {
    pub vm_id: String,
    pub agent_version: Option<String>,
    pub os_type: Option<String>,
    pub os_name: Option<String>,
    pub hostname: Option<String>,
    pub state: String,
    pub last_heartbeat: Option<String>,
    pub capabilities: String,
    pub guest_info: String,
}

#[derive(Subcommand)]
pub enum GuestCommands {
    /// List all VMs with guest agent status
    Status,
    /// Show guest OS info for a specific VM
    Info {
        /// VM ID
        vm_id: String,
    },
    /// Initiate clean shutdown via guest agent
    Shutdown {
        /// VM ID
        vm_id: String,
    },
    /// Execute command in guest
    Exec {
        /// VM ID
        vm_id: String,
        /// Command to execute
        #[arg(last = true)]
        command: Vec<String>,
    },
}

pub async fn handle(cmd: GuestCommands, ctx: &CliContext) -> Result<()> {
    match cmd {
        GuestCommands::Status => handle_status(ctx).await,
        GuestCommands::Info { vm_id } => handle_info(ctx, &vm_id).await,
        GuestCommands::Shutdown { vm_id } => handle_shutdown(ctx, &vm_id).await,
        GuestCommands::Exec { vm_id, command } => handle_exec(ctx, &vm_id, &command).await,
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
    let url = format!("{}/api/v1/guest/agents", base);

    let agents: Vec<GuestAgentInfo> = match http_client().get(&url).send().await {
        Ok(resp) => resp.json().await.context("Failed to parse guest agents")?,
        Err(_) => {
            print_demo_warning();
            vec![GuestAgentInfo {
                vm_id: "demo-vm-01".into(),
                agent_version: Some("0.1.0".into()),
                os_type: Some("linux".into()),
                os_name: Some("Ubuntu 24.04 LTS".into()),
                hostname: Some("web-01".into()),
                state: "connected".into(),
                last_heartbeat: Some("2024-01-01T00:00:00Z".into()),
                capabilities: "shutdown,time_sync,exec,file_transfer,freeze".into(),
                guest_info: "{}".into(),
            }]
        }
    };

    match ctx.format {
        OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&agents)?),
        OutputFormat::Table => {
            if agents.is_empty() {
                println!("No guest agents connected.");
                return Ok(());
            }
            println!(
                "{:<36} {:<15} {:<12} {:<25} {:<10}",
                "VM", "HOSTNAME", "STATE", "OS", "VERSION"
            );
            for agent in &agents {
                let state_colored = match agent.state.as_str() {
                    "connected" => agent.state.green().to_string(),
                    "disconnected" => agent.state.red().to_string(),
                    _ => agent.state.yellow().to_string(),
                };
                println!(
                    "{:<36} {:<15} {:<12} {:<25} {:<10}",
                    &agent.vm_id[..8.min(agent.vm_id.len())],
                    agent.hostname.as_deref().unwrap_or("-"),
                    state_colored,
                    agent.os_name.as_deref().unwrap_or("-"),
                    agent.agent_version.as_deref().unwrap_or("-")
                );
            }
        }
    }
    Ok(())
}

async fn handle_info(ctx: &CliContext, vm_id: &str) -> Result<()> {
    let base = center_url(ctx);
    let url = format!("{}/api/v1/guest/agents/{}", base, vm_id);

    let agent: GuestAgentInfo = match http_client().get(&url).send().await {
        Ok(resp) if resp.status().is_success() => {
            resp.json().await.context("Failed to parse guest info")?
        }
        _ => {
            print_demo_warning();
            GuestAgentInfo {
                vm_id: vm_id.to_string(),
                agent_version: Some("0.1.0".into()),
                os_type: Some("linux".into()),
                os_name: Some("Ubuntu 24.04 LTS".into()),
                hostname: Some("guest-vm".into()),
                state: "connected".into(),
                last_heartbeat: Some("2024-01-01T00:00:00Z".into()),
                capabilities: "shutdown,time_sync,exec,file_transfer,freeze".into(),
                guest_info: "{}".into(),
            }
        }
    };

    match ctx.format {
        OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&agent)?),
        OutputFormat::Table => {
            println!("{}", "Guest Agent Info".bold().underline());
            println!();
            println!("  VM ID:           {}", agent.vm_id);
            println!(
                "  Hostname:        {}",
                agent.hostname.as_deref().unwrap_or("-")
            );
            println!(
                "  OS:              {}",
                agent.os_name.as_deref().unwrap_or("-")
            );
            println!(
                "  OS Type:         {}",
                agent.os_type.as_deref().unwrap_or("-")
            );
            println!(
                "  Agent Version:   {}",
                agent.agent_version.as_deref().unwrap_or("-")
            );
            println!(
                "  State:           {}",
                match agent.state.as_str() {
                    "connected" => agent.state.green().to_string(),
                    _ => agent.state.red().to_string(),
                }
            );
            println!(
                "  Last Heartbeat:  {}",
                agent.last_heartbeat.as_deref().unwrap_or("-")
            );
            println!("  Capabilities:    {}", agent.capabilities);
        }
    }
    Ok(())
}

async fn handle_shutdown(ctx: &CliContext, vm_id: &str) -> Result<()> {
    let base = center_url(ctx);
    let url = format!("{}/api/v1/guest/vms/{}/shutdown", base, vm_id);

    match http_client().post(&url).send().await {
        Ok(resp) if resp.status().is_success() => {
            super::print_success(&format!("Shutdown request sent to VM {}", vm_id));
        }
        _ => {
            print_demo_warning();
            super::print_success(&format!("Shutdown request sent to VM {} (demo)", vm_id));
        }
    }
    Ok(())
}

async fn handle_exec(ctx: &CliContext, vm_id: &str, command: &[String]) -> Result<()> {
    if command.is_empty() {
        super::print_error("No command specified");
        return Ok(());
    }

    let base = center_url(ctx);
    let url = format!("{}/api/v1/guest/vms/{}/exec", base, vm_id);
    let body = serde_json::json!({
        "command": command[0],
        "args": &command[1..],
    });

    match http_client().post(&url).json(&body).send().await {
        Ok(resp) if resp.status().is_success() => {
            super::print_success(&format!("Exec request sent: {}", command.join(" ")));
        }
        _ => {
            print_demo_warning();
            super::print_success(&format!("Exec request sent (demo): {}", command.join(" ")));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guest_agent_info_deserializes() {
        let json = r#"{"vm_id":"abc","agent_version":"0.1.0","os_type":"linux","os_name":"Ubuntu","hostname":"test","state":"connected","last_heartbeat":"2024-01-01T00:00:00Z","capabilities":"shutdown","guest_info":"{}"}"#;
        let info: GuestAgentInfo = serde_json::from_str(json).unwrap();
        assert_eq!(info.state, "connected");
    }
}
