//! Virtual network and switch management commands for QuantaVirt CLI.
//!
//! Provides subcommands for listing virtual switches and connections, creating
//! and deleting virtual switches, and attaching/detaching VM NICs.

use anyhow::{Context, Result};
use clap::{Subcommand, ValueEnum};
use colored::Colorize;
use serde::{Deserialize, Serialize};
use tabled::{Table, Tabled};

use super::{print_demo_warning, print_error, print_success, ApiClient, CliContext, OutputFormat};

// ---------------------------------------------------------------------------
// Data models
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SwitchType {
    Nat,
    Bridge,
}

impl std::fmt::Display for SwitchType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SwitchType::Nat => write!(f, "nat"),
            SwitchType::Bridge => write!(f, "bridge"),
        }
    }
}

#[derive(Debug, Tabled, Serialize, Deserialize)]
pub struct VirtualSwitch {
    #[tabled(rename = "NAME")]
    pub name: String,
    #[tabled(rename = "TYPE")]
    pub switch_type: String,
    #[tabled(rename = "SUBNET")]
    pub subnet: String,
    #[tabled(rename = "CONNECTED VMS")]
    pub connected_vms: String,
    #[tabled(rename = "STATUS")]
    pub status: String,
}

#[derive(Debug, Tabled, Serialize, Deserialize)]
pub struct NicConnection {
    #[tabled(rename = "VM")]
    pub vm_name: String,
    #[tabled(rename = "MAC ADDRESS")]
    pub mac: String,
    #[tabled(rename = "SWITCH")]
    pub switch: String,
    #[tabled(rename = "IP ADDRESS")]
    pub ip_address: String,
    #[tabled(rename = "MODEL")]
    pub model: String,
}

#[derive(Debug, Serialize)]
pub struct CreateSwitchRequest {
    pub name: String,
    pub switch_type: String,
}

#[derive(Debug, Serialize)]
pub struct AttachNicRequest {
    pub vm_name: String,
    pub switch_name: String,
}

// ---------------------------------------------------------------------------
// CLI subcommands
// ---------------------------------------------------------------------------

#[derive(Subcommand)]
pub enum NetworkCommands {
    /// List virtual switches and NIC connections
    List,

    /// Create a new virtual switch
    CreateSwitch {
        /// Switch name
        #[arg(long)]
        name: String,

        /// Switch type (nat or bridge)
        #[arg(long, value_enum, default_value = "nat")]
        r#type: SwitchType,
    },

    /// Delete a virtual switch
    DeleteSwitch {
        /// Switch name
        name: String,
    },

    /// Attach a VM NIC to a virtual switch
    Attach {
        /// VM name
        vm_name: String,

        /// Target virtual switch
        #[arg(long)]
        switch: String,
    },

    /// Detach a VM NIC from a virtual switch
    Detach {
        /// VM name
        vm_name: String,

        /// Target virtual switch
        #[arg(long)]
        switch: String,
    },
}

// ---------------------------------------------------------------------------
// Handler
// ---------------------------------------------------------------------------

pub async fn handle(cmd: NetworkCommands, ctx: &CliContext) -> Result<()> {
    let client = ApiClient::new(&ctx.api_url);
    let reachable = client.is_reachable().await;

    match cmd {
        NetworkCommands::List => handle_list(ctx, &client, reachable).await,
        NetworkCommands::CreateSwitch { name, r#type } => {
            handle_create_switch(ctx, &client, reachable, &name, r#type).await
        }
        NetworkCommands::DeleteSwitch { name } => {
            handle_delete_switch(ctx, &client, reachable, &name).await
        }
        NetworkCommands::Attach { vm_name, switch } => {
            handle_attach(ctx, &client, reachable, &vm_name, &switch).await
        }
        NetworkCommands::Detach { vm_name, switch } => {
            handle_detach(ctx, &client, reachable, &vm_name, &switch).await
        }
    }
}

// ---------------------------------------------------------------------------
// Subcommand implementations
// ---------------------------------------------------------------------------

async fn handle_list(ctx: &CliContext, client: &ApiClient, reachable: bool) -> Result<()> {
    let (switches, connections): (Vec<VirtualSwitch>, Vec<NicConnection>) = if reachable {
        let sw_resp = client
            .get::<Vec<VirtualSwitch>>("/api/v1/network/switches")
            .await
            .context("Failed to list switches")?;
        let nic_resp = client
            .get::<Vec<NicConnection>>("/api/v1/network/connections")
            .await
            .context("Failed to list connections")?;
        (
            sw_resp.data.unwrap_or_default(),
            nic_resp.data.unwrap_or_default(),
        )
    } else {
        print_demo_warning();
        (demo_switches(), demo_connections())
    };

    match ctx.format {
        OutputFormat::Json => {
            let combined = serde_json::json!({
                "switches": switches,
                "connections": connections,
            });
            println!("{}", serde_json::to_string_pretty(&combined)?);
        }
        OutputFormat::Table => {
            println!("{}", "Virtual Switches".bold().underline());
            if switches.is_empty() {
                println!("  No virtual switches configured.");
            } else {
                let table = Table::new(&switches).to_string();
                println!("{}", table);
            }

            println!("\n{}", "NIC Connections".bold().underline());
            if connections.is_empty() {
                println!("  No NIC connections.");
            } else {
                let table = Table::new(&connections).to_string();
                println!("{}", table);
            }
        }
    }
    Ok(())
}

async fn handle_create_switch(
    ctx: &CliContext,
    client: &ApiClient,
    reachable: bool,
    name: &str,
    switch_type: SwitchType,
) -> Result<()> {
    if reachable {
        let req = CreateSwitchRequest {
            name: name.to_string(),
            switch_type: switch_type.to_string(),
        };
        let resp = client
            .post::<_, serde_json::Value>("/api/v1/network/switches", &req)
            .await
            .context("Failed to create switch")?;

        if resp.success {
            print_success(&format!("Virtual switch '{}' created ({})", name, switch_type));
        } else {
            print_error(&format!(
                "Failed to create switch: {}",
                resp.error.unwrap_or_else(|| "unknown error".into())
            ));
        }
    } else {
        print_demo_warning();
        print_success(&format!(
            "Virtual switch '{}' created ({}) (demo)",
            name, switch_type
        ));
    }

    match ctx.format {
        OutputFormat::Json => {
            let info = serde_json::json!({
                "name": name,
                "type": switch_type.to_string(),
                "status": "created"
            });
            println!("{}", serde_json::to_string_pretty(&info)?);
        }
        OutputFormat::Table => {}
    }
    Ok(())
}

async fn handle_delete_switch(
    _ctx: &CliContext,
    client: &ApiClient,
    reachable: bool,
    name: &str,
) -> Result<()> {
    if reachable {
        let resp = client
            .delete::<serde_json::Value>(&format!("/api/v1/network/switches/{}", name))
            .await
            .context("Failed to delete switch")?;

        if resp.success {
            print_success(&format!("Virtual switch '{}' deleted", name));
        } else {
            print_error(&format!(
                "Failed to delete switch '{}': {}",
                name,
                resp.error.unwrap_or_else(|| "unknown error".into())
            ));
        }
    } else {
        print_demo_warning();
        print_success(&format!("Virtual switch '{}' deleted (demo)", name));
    }
    Ok(())
}

async fn handle_attach(
    _ctx: &CliContext,
    client: &ApiClient,
    reachable: bool,
    vm_name: &str,
    switch: &str,
) -> Result<()> {
    if reachable {
        let req = AttachNicRequest {
            vm_name: vm_name.to_string(),
            switch_name: switch.to_string(),
        };
        let resp = client
            .post::<_, serde_json::Value>(
                &format!("/api/v1/vms/{}/nics", vm_name),
                &req,
            )
            .await
            .context("Failed to attach NIC")?;

        if resp.success {
            print_success(&format!(
                "VM '{}' connected to switch '{}'",
                vm_name, switch
            ));
        } else {
            print_error(&format!(
                "Failed to attach NIC: {}",
                resp.error.unwrap_or_else(|| "unknown error".into())
            ));
        }
    } else {
        print_demo_warning();
        print_success(&format!(
            "VM '{}' connected to switch '{}' (demo)",
            vm_name, switch
        ));
    }
    Ok(())
}

async fn handle_detach(
    _ctx: &CliContext,
    client: &ApiClient,
    reachable: bool,
    vm_name: &str,
    switch: &str,
) -> Result<()> {
    if reachable {
        let body = serde_json::json!({ "switch_name": switch });
        let resp = client
            .post::<_, serde_json::Value>(
                &format!("/api/v1/vms/{}/nics/detach", vm_name),
                &body,
            )
            .await
            .context("Failed to detach NIC")?;

        if resp.success {
            print_success(&format!(
                "VM '{}' disconnected from switch '{}'",
                vm_name, switch
            ));
        } else {
            print_error(&format!(
                "Failed to detach NIC: {}",
                resp.error.unwrap_or_else(|| "unknown error".into())
            ));
        }
    } else {
        print_demo_warning();
        print_success(&format!(
            "VM '{}' disconnected from switch '{}' (demo)",
            vm_name, switch
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Demo / mock data
// ---------------------------------------------------------------------------

fn demo_switches() -> Vec<VirtualSwitch> {
    vec![
        VirtualSwitch {
            name: "default".into(),
            switch_type: "nat".into(),
            subnet: "10.0.0.0/24".into(),
            connected_vms: "2".into(),
            status: "active".into(),
        },
        VirtualSwitch {
            name: "internal".into(),
            switch_type: "bridge".into(),
            subnet: "192.168.100.0/24".into(),
            connected_vms: "1".into(),
            status: "active".into(),
        },
    ]
}

fn demo_connections() -> Vec<NicConnection> {
    vec![
        NicConnection {
            vm_name: "web-server-01".into(),
            mac: "52:54:00:12:34:56".into(),
            switch: "default".into(),
            ip_address: "10.0.0.2".into(),
            model: "virtio-net".into(),
        },
        NicConnection {
            vm_name: "db-primary".into(),
            mac: "52:54:00:12:34:57".into(),
            switch: "default".into(),
            ip_address: "10.0.0.3".into(),
            model: "virtio-net".into(),
        },
        NicConnection {
            vm_name: "db-primary".into(),
            mac: "52:54:00:12:34:58".into(),
            switch: "internal".into(),
            ip_address: "192.168.100.2".into(),
            model: "virtio-net".into(),
        },
    ]
}
