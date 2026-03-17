//! SDN (Software-Defined Networking) management commands.

#![allow(dead_code)]

use anyhow::{Context, Result};
use clap::Subcommand;
use colored::Colorize;
use serde::{Deserialize, Serialize};

use super::{print_demo_warning, CliContext, OutputFormat};

#[derive(Debug, Serialize, Deserialize)]
pub struct SdnStatus {
    pub networks_total: i64,
    pub networks_active: i64,
    pub ports_total: i64,
    pub security_groups_total: i64,
    pub tunnels_up: i64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SdnNetwork {
    pub id: String,
    pub name: String,
    pub vni: i64,
    pub subnet: String,
    pub gateway: Option<String>,
    pub state: String,
    pub created_at: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SecurityGroup {
    pub id: String,
    pub name: String,
    pub network_id: String,
    pub description: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct FirewallRule {
    pub id: String,
    pub sg_id: String,
    pub direction: String,
    pub protocol: Option<String>,
    pub port_min: Option<i64>,
    pub port_max: Option<i64>,
    pub action: String,
    pub priority: i64,
}

#[derive(Subcommand)]
pub enum NetCommands {
    /// Display SDN status
    Status,
    /// List virtual networks
    List,
    /// Create a virtual network
    Create {
        /// Network name
        #[arg(long)]
        name: String,
        /// Subnet CIDR (e.g., 10.100.0.0/24)
        #[arg(long)]
        subnet: String,
        /// VXLAN Network Identifier
        #[arg(long)]
        vni: i64,
        /// Gateway IP
        #[arg(long)]
        gateway: Option<String>,
    },
    /// Delete a virtual network
    Delete {
        /// Network ID
        id: String,
    },
    /// Add VM port to a network
    PortAdd {
        /// Network ID
        #[arg(long)]
        network: String,
        /// VM ID
        #[arg(long)]
        vm: String,
    },
    /// List security groups
    SgList,
    /// Create a security group
    SgCreate {
        /// Security group name
        #[arg(long)]
        name: String,
        /// Network ID
        #[arg(long)]
        network: String,
        /// Description
        #[arg(long, default_value = "")]
        description: String,
    },
    /// Add firewall rule to security group
    SgAddRule {
        /// Security group ID
        #[arg(long)]
        sg: String,
        /// Direction: ingress or egress
        #[arg(long)]
        direction: String,
        /// Protocol: tcp, udp, icmp, any
        #[arg(long)]
        protocol: Option<String>,
        /// Port number
        #[arg(long)]
        port: Option<i64>,
        /// Action: allow or deny
        #[arg(long, default_value = "allow")]
        action: String,
    },
}

pub async fn handle(cmd: NetCommands, ctx: &CliContext) -> Result<()> {
    match cmd {
        NetCommands::Status => handle_status(ctx).await,
        NetCommands::List => handle_list(ctx).await,
        NetCommands::Create {
            name,
            subnet,
            vni,
            gateway,
        } => handle_create(ctx, &name, &subnet, vni, gateway.as_deref()).await,
        NetCommands::Delete { id } => handle_delete(ctx, &id).await,
        NetCommands::PortAdd { network, vm } => handle_port_add(ctx, &network, &vm).await,
        NetCommands::SgList => handle_sg_list(ctx).await,
        NetCommands::SgCreate {
            name,
            network,
            description,
        } => handle_sg_create(ctx, &name, &network, &description).await,
        NetCommands::SgAddRule {
            sg,
            direction,
            protocol,
            port,
            action,
        } => handle_sg_add_rule(ctx, &sg, &direction, protocol.as_deref(), port, &action).await,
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
    let url = format!("{}/api/v1/sdn/status", base);

    let status: SdnStatus = match http_client().get(&url).send().await {
        Ok(resp) => resp.json().await.context("Failed to parse SDN status")?,
        Err(_) => {
            print_demo_warning();
            SdnStatus {
                networks_total: 3,
                networks_active: 3,
                ports_total: 12,
                security_groups_total: 4,
                tunnels_up: 6,
            }
        }
    };

    match ctx.format {
        OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&status)?),
        OutputFormat::Table => {
            println!("{}", "QuantaNet SDN Status".bold().underline());
            println!();
            println!(
                "  Networks:        {}/{} active",
                status.networks_active, status.networks_total
            );
            println!("  Ports:           {}", status.ports_total);
            println!("  Security Groups: {}", status.security_groups_total);
            println!("  Tunnels Up:      {}", status.tunnels_up);
        }
    }
    Ok(())
}

async fn handle_list(ctx: &CliContext) -> Result<()> {
    let base = center_url(ctx);
    let url = format!("{}/api/v1/sdn/networks", base);

    let networks: Vec<SdnNetwork> = match http_client().get(&url).send().await {
        Ok(resp) => resp.json().await.context("Failed to parse networks")?,
        Err(_) => {
            print_demo_warning();
            vec![]
        }
    };

    match ctx.format {
        OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&networks)?),
        OutputFormat::Table => {
            if networks.is_empty() {
                println!("No virtual networks.");
                return Ok(());
            }
            println!(
                "{:<36} {:<20} {:<8} {:<20} {:<10}",
                "ID", "NAME", "VNI", "SUBNET", "STATE"
            );
            for net in &networks {
                let state_colored = match net.state.as_str() {
                    "active" => net.state.green().to_string(),
                    _ => net.state.yellow().to_string(),
                };
                println!(
                    "{:<36} {:<20} {:<8} {:<20} {:<10}",
                    &net.id[..8.min(net.id.len())],
                    net.name,
                    net.vni,
                    net.subnet,
                    state_colored
                );
            }
        }
    }
    Ok(())
}

async fn handle_create(
    ctx: &CliContext,
    name: &str,
    subnet: &str,
    vni: i64,
    gateway: Option<&str>,
) -> Result<()> {
    let base = center_url(ctx);
    let url = format!("{}/api/v1/sdn/networks", base);
    let body =
        serde_json::json!({ "name": name, "subnet": subnet, "vni": vni, "gateway": gateway });

    match http_client().post(&url).json(&body).send().await {
        Ok(resp) if resp.status().is_success() => {
            let net: SdnNetwork = resp.json().await?;
            super::print_success(&format!(
                "Network '{}' created (VNI={}, subnet={})",
                net.name, net.vni, net.subnet
            ));
        }
        _ => {
            print_demo_warning();
            super::print_success(&format!("Network '{}' created (demo)", name));
        }
    }
    Ok(())
}

async fn handle_delete(ctx: &CliContext, id: &str) -> Result<()> {
    let base = center_url(ctx);
    let url = format!("{}/api/v1/sdn/networks/{}", base, id);

    match http_client().delete(&url).send().await {
        Ok(resp) if resp.status().is_success() => {
            super::print_success(&format!("Network {} deleted", id));
        }
        _ => {
            print_demo_warning();
            super::print_success(&format!("Network {} deleted (demo)", id));
        }
    }
    Ok(())
}

async fn handle_port_add(ctx: &CliContext, network: &str, vm: &str) -> Result<()> {
    let base = center_url(ctx);
    let url = format!("{}/api/v1/sdn/ports", base);
    let mac = format!(
        "52:54:00:{:02x}:{:02x}:{:02x}",
        rand_byte(),
        rand_byte(),
        rand_byte()
    );
    let body = serde_json::json!({
        "network_id": network, "vm_id": vm, "mac": mac, "host_id": "local"
    });

    match http_client().post(&url).json(&body).send().await {
        Ok(resp) if resp.status().is_success() => {
            super::print_success(&format!(
                "Port created for VM {} on network {} (MAC={})",
                vm, network, mac
            ));
        }
        _ => {
            print_demo_warning();
            super::print_success(&format!("Port created for VM {} (demo)", vm));
        }
    }
    Ok(())
}

fn rand_byte() -> u8 {
    (std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .subsec_nanos()
        % 256) as u8
}

async fn handle_sg_list(ctx: &CliContext) -> Result<()> {
    let base = center_url(ctx);
    let url = format!("{}/api/v1/sdn/security-groups", base);

    let sgs: Vec<SecurityGroup> = match http_client().get(&url).send().await {
        Ok(resp) => resp
            .json()
            .await
            .context("Failed to parse security groups")?,
        Err(_) => {
            print_demo_warning();
            vec![]
        }
    };

    match ctx.format {
        OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&sgs)?),
        OutputFormat::Table => {
            if sgs.is_empty() {
                println!("No security groups.");
                return Ok(());
            }
            println!("{:<36} {:<20} {:<36} DESCRIPTION", "ID", "NAME", "NETWORK");
            for sg in &sgs {
                println!(
                    "{:<36} {:<20} {:<36} {}",
                    &sg.id[..8.min(sg.id.len())],
                    sg.name,
                    &sg.network_id[..8.min(sg.network_id.len())],
                    sg.description
                );
            }
        }
    }
    Ok(())
}

async fn handle_sg_create(
    ctx: &CliContext,
    name: &str,
    network: &str,
    description: &str,
) -> Result<()> {
    let base = center_url(ctx);
    let url = format!("{}/api/v1/sdn/security-groups", base);
    let body =
        serde_json::json!({ "name": name, "network_id": network, "description": description });

    match http_client().post(&url).json(&body).send().await {
        Ok(resp) if resp.status().is_success() => {
            let sg: SecurityGroup = resp.json().await?;
            super::print_success(&format!("Security group '{}' created", sg.name));
        }
        _ => {
            print_demo_warning();
            super::print_success(&format!("Security group '{}' created (demo)", name));
        }
    }
    Ok(())
}

async fn handle_sg_add_rule(
    ctx: &CliContext,
    sg: &str,
    direction: &str,
    protocol: Option<&str>,
    port: Option<i64>,
    action: &str,
) -> Result<()> {
    let base = center_url(ctx);
    let url = format!("{}/api/v1/sdn/security-groups/{}/rules", base, sg);
    let body = serde_json::json!({
        "direction": direction, "protocol": protocol,
        "port_min": port, "port_max": port, "action": action
    });

    match http_client().post(&url).json(&body).send().await {
        Ok(resp) if resp.status().is_success() => {
            super::print_success(&format!(
                "Rule added: {} {} {:?} port {:?} → {}",
                direction,
                protocol.unwrap_or("any"),
                port,
                port,
                action
            ));
        }
        _ => {
            print_demo_warning();
            super::print_success("Rule added (demo)");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sdn_status_deserializes() {
        let json = r#"{"networks_total":3,"networks_active":3,"ports_total":12,"security_groups_total":4,"tunnels_up":6}"#;
        let status: SdnStatus = serde_json::from_str(json).unwrap();
        assert_eq!(status.networks_total, 3);
    }

    #[test]
    fn sdn_network_deserializes() {
        let json = r#"{"id":"abc","name":"prod","vni":100,"subnet":"10.0.0.0/24","gateway":null,"state":"active","created_at":"2024-01-01"}"#;
        let net: SdnNetwork = serde_json::from_str(json).unwrap();
        assert_eq!(net.name, "prod");
        assert_eq!(net.vni, 100);
    }
}
