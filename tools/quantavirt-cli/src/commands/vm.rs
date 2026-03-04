//! VM lifecycle management commands for QuantaVirt CLI.
//!
//! Provides subcommands for creating, starting, stopping, destroying, inspecting,
//! snapshotting, and attaching to virtual machine serial consoles.

use anyhow::{Context, Result};
use clap::Subcommand;
use colored::Colorize;
use serde::{Deserialize, Serialize};
use tabled::{Table, Tabled};

use super::{print_demo_warning, print_error, print_success, ApiClient, CliContext, OutputFormat};

// ---------------------------------------------------------------------------
// Data models
// ---------------------------------------------------------------------------

/// VM state as reported by the hypervisor.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VmState {
    Running,
    Stopped,
    Paused,
    Creating,
    Error,
}

impl std::fmt::Display for VmState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VmState::Running => write!(f, "{}", "running".green()),
            VmState::Stopped => write!(f, "{}", "stopped".red()),
            VmState::Paused => write!(f, "{}", "paused".yellow()),
            VmState::Creating => write!(f, "{}", "creating".cyan()),
            VmState::Error => write!(f, "{}", "error".red().bold()),
        }
    }
}

/// Summary row used for table output in `vm list`.
#[derive(Tabled, Serialize, Deserialize)]
pub struct VmSummary {
    #[tabled(rename = "ID")]
    pub id: String,
    #[tabled(rename = "NAME")]
    pub name: String,
    #[tabled(rename = "STATE")]
    pub state: String,
    #[tabled(rename = "CPUS")]
    pub cpus: u32,
    #[tabled(rename = "MEMORY")]
    pub memory: String,
}

/// Detailed VM information returned by `vm info`.
#[derive(Debug, Serialize, Deserialize)]
pub struct VmInfo {
    pub id: String,
    pub name: String,
    pub state: String,
    pub cpus: u32,
    pub memory_mb: u64,
    pub disks: Vec<DiskAttachment>,
    pub nics: Vec<NicAttachment>,
    pub created_at: String,
    pub uptime_seconds: Option<u64>,
    pub pid: Option<u32>,
    pub console_path: Option<String>,
    pub snapshots: Vec<SnapshotInfo>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct DiskAttachment {
    pub path: String,
    pub format: String,
    pub size_gb: f64,
    pub readonly: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct NicAttachment {
    pub mac: String,
    pub switch: String,
    pub model: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SnapshotInfo {
    pub name: String,
    pub created_at: String,
    pub size_mb: u64,
}

/// Request body for creating a VM.
#[derive(Debug, Serialize)]
pub struct VmCreateRequest {
    pub name: String,
    pub cpus: u32,
    pub memory_mb: u64,
    pub disk_path: String,
}

/// Request body for creating a snapshot.
#[derive(Debug, Serialize)]
pub struct SnapshotCreateRequest {
    pub vm_name: String,
    pub snapshot_name: String,
}

// ---------------------------------------------------------------------------
// CLI subcommands
// ---------------------------------------------------------------------------

#[derive(Subcommand)]
pub enum VmCommands {
    /// List all virtual machines
    List,

    /// Create a new virtual machine
    Create {
        /// VM name
        #[arg(long)]
        name: String,

        /// Number of virtual CPUs
        #[arg(long, default_value_t = 2)]
        cpus: u32,

        /// Memory size (e.g. 1024M, 2G)
        #[arg(long, default_value = "1G")]
        memory: String,

        /// Path to root disk image
        #[arg(long)]
        disk: String,
    },

    /// Start a stopped virtual machine
    Start {
        /// VM name
        name: String,
    },

    /// Stop a running virtual machine
    Stop {
        /// VM name
        name: String,

        /// Force immediate power-off instead of ACPI shutdown
        #[arg(long, default_value_t = false)]
        force: bool,
    },

    /// Destroy (permanently delete) a virtual machine
    Destroy {
        /// VM name
        name: String,
    },

    /// Display detailed information about a virtual machine
    Info {
        /// VM name
        name: String,
    },

    /// Attach to a VM serial console
    Console {
        /// VM name
        name: String,
    },

    /// Create a point-in-time snapshot of a virtual machine
    Snapshot {
        /// VM name
        vm_name: String,

        /// Snapshot name
        #[arg(long)]
        name: String,
    },
}

// ---------------------------------------------------------------------------
// Handler
// ---------------------------------------------------------------------------

pub async fn handle(cmd: VmCommands, ctx: &CliContext) -> Result<()> {
    let client = ApiClient::new(&ctx.api_url);
    let reachable = client.is_reachable().await;

    match cmd {
        VmCommands::List => handle_list(ctx, &client, reachable).await,
        VmCommands::Create {
            name,
            cpus,
            memory,
            disk,
        } => handle_create(ctx, &client, reachable, &name, cpus, &memory, &disk).await,
        VmCommands::Start { name } => handle_start(ctx, &client, reachable, &name).await,
        VmCommands::Stop { name, force } => {
            handle_stop(ctx, &client, reachable, &name, force).await
        }
        VmCommands::Destroy { name } => handle_destroy(ctx, &client, reachable, &name).await,
        VmCommands::Info { name } => handle_info(ctx, &client, reachable, &name).await,
        VmCommands::Console { name } => handle_console(ctx, &client, reachable, &name).await,
        VmCommands::Snapshot { vm_name, name } => {
            handle_snapshot(ctx, &client, reachable, &vm_name, &name).await
        }
    }
}

// ---------------------------------------------------------------------------
// Subcommand implementations
// ---------------------------------------------------------------------------

async fn handle_list(ctx: &CliContext, client: &ApiClient, reachable: bool) -> Result<()> {
    let vms: Vec<VmSummary> = if reachable {
        let resp = client
            .get::<Vec<VmSummary>>("/api/v1/vms")
            .await
            .context("Failed to list VMs")?;
        resp.data.unwrap_or_default()
    } else {
        print_demo_warning();
        demo_vm_list()
    };

    match ctx.format {
        OutputFormat::Json => {
            println!("{}", serde_json::to_string_pretty(&vms)?);
        }
        OutputFormat::Table => {
            if vms.is_empty() {
                println!("No virtual machines found.");
            } else {
                let table = Table::new(&vms).to_string();
                println!("{}", table);
                println!("\n{} VM(s) total", vms.len());
            }
        }
    }
    Ok(())
}

async fn handle_create(
    ctx: &CliContext,
    client: &ApiClient,
    reachable: bool,
    name: &str,
    cpus: u32,
    memory: &str,
    disk: &str,
) -> Result<()> {
    let memory_mb = parse_memory_size(memory)?;

    if reachable {
        let req = VmCreateRequest {
            name: name.to_string(),
            cpus,
            memory_mb,
            disk_path: disk.to_string(),
        };
        let resp = client
            .post::<_, serde_json::Value>("/api/v1/vms", &req)
            .await
            .context("Failed to create VM")?;

        if resp.success {
            print_success(&format!("VM '{}' created successfully", name));
        } else {
            print_error(&format!(
                "Failed to create VM: {}",
                resp.error.unwrap_or_else(|| "unknown error".into())
            ));
        }
    } else {
        print_demo_warning();
        let id = uuid::Uuid::new_v4();
        println!(
            "{} VM '{}' would be created:",
            "DEMO".cyan().bold(),
            name.bold()
        );
        println!("  ID:     {}", id);
        println!("  CPUs:   {}", cpus);
        println!("  Memory: {} MB", memory_mb);
        println!("  Disk:   {}", disk);
    }

    match ctx.format {
        OutputFormat::Json => {
            let info = serde_json::json!({
                "name": name,
                "cpus": cpus,
                "memory_mb": memory_mb,
                "disk": disk,
                "status": "created"
            });
            println!("{}", serde_json::to_string_pretty(&info)?);
        }
        OutputFormat::Table => {}
    }
    Ok(())
}

async fn handle_start(
    _ctx: &CliContext,
    client: &ApiClient,
    reachable: bool,
    name: &str,
) -> Result<()> {
    if reachable {
        let resp = client
            .post::<_, serde_json::Value>(&format!("/api/v1/vms/{}/start", name), &())
            .await
            .context("Failed to start VM")?;

        if resp.success {
            print_success(&format!("VM '{}' started", name));
        } else {
            print_error(&format!(
                "Failed to start VM '{}': {}",
                name,
                resp.error.unwrap_or_else(|| "unknown error".into())
            ));
        }
    } else {
        print_demo_warning();
        print_success(&format!("VM '{}' started (demo)", name));
    }
    Ok(())
}

async fn handle_stop(
    _ctx: &CliContext,
    client: &ApiClient,
    reachable: bool,
    name: &str,
    force: bool,
) -> Result<()> {
    let method = if force { "force-stop" } else { "stop" };

    if reachable {
        let body = serde_json::json!({ "force": force });
        let resp = client
            .post::<_, serde_json::Value>(&format!("/api/v1/vms/{}/{}", name, method), &body)
            .await
            .context("Failed to stop VM")?;

        if resp.success {
            if force {
                print_success(&format!("VM '{}' force-stopped", name));
            } else {
                print_success(&format!("VM '{}' sent ACPI shutdown", name));
            }
        } else {
            print_error(&format!(
                "Failed to stop VM '{}': {}",
                name,
                resp.error.unwrap_or_else(|| "unknown error".into())
            ));
        }
    } else {
        print_demo_warning();
        if force {
            print_success(&format!("VM '{}' force-stopped (demo)", name));
        } else {
            print_success(&format!("VM '{}' sent ACPI shutdown (demo)", name));
        }
    }
    Ok(())
}

async fn handle_destroy(
    _ctx: &CliContext,
    client: &ApiClient,
    reachable: bool,
    name: &str,
) -> Result<()> {
    if reachable {
        let resp = client
            .delete::<serde_json::Value>(&format!("/api/v1/vms/{}", name))
            .await
            .context("Failed to destroy VM")?;

        if resp.success {
            print_success(&format!("VM '{}' destroyed", name));
        } else {
            print_error(&format!(
                "Failed to destroy VM '{}': {}",
                name,
                resp.error.unwrap_or_else(|| "unknown error".into())
            ));
        }
    } else {
        print_demo_warning();
        print_success(&format!("VM '{}' destroyed (demo)", name));
    }
    Ok(())
}

async fn handle_info(
    ctx: &CliContext,
    client: &ApiClient,
    reachable: bool,
    name: &str,
) -> Result<()> {
    let info: VmInfo = if reachable {
        let resp = client
            .get::<VmInfo>(&format!("/api/v1/vms/{}", name))
            .await
            .context("Failed to get VM info")?;
        resp.data
            .ok_or_else(|| anyhow::anyhow!("VM '{}' not found", name))?
    } else {
        print_demo_warning();
        demo_vm_info(name)
    };

    match ctx.format {
        OutputFormat::Json => {
            println!("{}", serde_json::to_string_pretty(&info)?);
        }
        OutputFormat::Table => {
            println!("{}", "Virtual Machine Details".bold().underline());
            println!("  ID:           {}", info.id);
            println!("  Name:         {}", info.name.bold());
            println!("  State:        {}", colorize_state(&info.state));
            println!("  CPUs:         {}", info.cpus);
            println!("  Memory:       {} MB", info.memory_mb);
            println!("  Created:      {}", info.created_at);
            if let Some(uptime) = info.uptime_seconds {
                println!("  Uptime:       {}", format_duration(uptime));
            }
            if let Some(pid) = info.pid {
                println!("  PID:          {}", pid);
            }
            if let Some(ref console) = info.console_path {
                println!("  Console:      {}", console);
            }

            if !info.disks.is_empty() {
                println!("\n  {}", "Disks:".bold());
                for d in &info.disks {
                    let ro = if d.readonly { " (ro)" } else { "" };
                    println!(
                        "    - {} [{}, {:.1} GB{}]",
                        d.path, d.format, d.size_gb, ro
                    );
                }
            }

            if !info.nics.is_empty() {
                println!("\n  {}", "Network Interfaces:".bold());
                for n in &info.nics {
                    println!("    - {} on {} ({})", n.mac, n.switch, n.model);
                }
            }

            if !info.snapshots.is_empty() {
                println!("\n  {}", "Snapshots:".bold());
                for s in &info.snapshots {
                    println!("    - {} [{}] ({} MB)", s.name, s.created_at, s.size_mb);
                }
            }
        }
    }
    Ok(())
}

async fn handle_console(
    _ctx: &CliContext,
    client: &ApiClient,
    reachable: bool,
    name: &str,
) -> Result<()> {
    if reachable {
        let resp = client
            .get::<VmInfo>(&format!("/api/v1/vms/{}", name))
            .await
            .context("Failed to get VM info for console")?;

        if let Some(info) = resp.data {
            if let Some(console_path) = info.console_path {
                println!(
                    "Attaching to console of VM '{}' at {}",
                    name.bold(),
                    console_path
                );
                println!("(Use Ctrl+] to detach)\n");
                // In a real implementation this would open the PTY / Unix socket.
                println!(
                    "{}",
                    "Console attachment requires a TTY and is not available in this context."
                        .yellow()
                );
            } else {
                print_error(&format!("VM '{}' has no console device configured", name));
            }
        } else {
            print_error(&format!("VM '{}' not found", name));
        }
    } else {
        print_demo_warning();
        println!(
            "Attaching to console of VM '{}' at /var/run/quantavirt/{}/console.sock",
            name.bold(),
            name
        );
        println!("(Use Ctrl+] to detach)\n");
        println!(
            "{}",
            "Console attachment requires a running management daemon."
                .yellow()
        );
    }
    Ok(())
}

async fn handle_snapshot(
    _ctx: &CliContext,
    client: &ApiClient,
    reachable: bool,
    vm_name: &str,
    snap_name: &str,
) -> Result<()> {
    if reachable {
        let req = SnapshotCreateRequest {
            vm_name: vm_name.to_string(),
            snapshot_name: snap_name.to_string(),
        };
        let resp = client
            .post::<_, serde_json::Value>(
                &format!("/api/v1/vms/{}/snapshots", vm_name),
                &req,
            )
            .await
            .context("Failed to create snapshot")?;

        if resp.success {
            print_success(&format!(
                "Snapshot '{}' created for VM '{}'",
                snap_name, vm_name
            ));
        } else {
            print_error(&format!(
                "Failed to create snapshot: {}",
                resp.error.unwrap_or_else(|| "unknown error".into())
            ));
        }
    } else {
        print_demo_warning();
        print_success(&format!(
            "Snapshot '{}' created for VM '{}' (demo)",
            snap_name, vm_name
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Parse a human-readable memory size string (e.g. "2G", "512M") into megabytes.
fn parse_memory_size(s: &str) -> Result<u64> {
    let s = s.trim();
    if s.is_empty() {
        anyhow::bail!("Empty memory size");
    }

    let (num_str, multiplier) = if s.ends_with('G') || s.ends_with('g') {
        (&s[..s.len() - 1], 1024u64)
    } else if s.ends_with('M') || s.ends_with('m') {
        (&s[..s.len() - 1], 1u64)
    } else if s.ends_with("GB") || s.ends_with("gb") {
        (&s[..s.len() - 2], 1024u64)
    } else if s.ends_with("MB") || s.ends_with("mb") {
        (&s[..s.len() - 2], 1u64)
    } else {
        // Assume megabytes if no suffix
        (s, 1u64)
    };

    let value: u64 = num_str
        .parse()
        .with_context(|| format!("Invalid memory size: '{}'", s))?;

    Ok(value * multiplier)
}

fn colorize_state(state: &str) -> String {
    match state {
        "running" => "running".green().to_string(),
        "stopped" => "stopped".red().to_string(),
        "paused" => "paused".yellow().to_string(),
        "creating" => "creating".cyan().to_string(),
        "error" => "error".red().bold().to_string(),
        other => other.to_string(),
    }
}

fn format_duration(seconds: u64) -> String {
    let days = seconds / 86400;
    let hours = (seconds % 86400) / 3600;
    let mins = (seconds % 3600) / 60;
    let secs = seconds % 60;

    if days > 0 {
        format!("{}d {}h {}m {}s", days, hours, mins, secs)
    } else if hours > 0 {
        format!("{}h {}m {}s", hours, mins, secs)
    } else if mins > 0 {
        format!("{}m {}s", mins, secs)
    } else {
        format!("{}s", secs)
    }
}

// ---------------------------------------------------------------------------
// Demo / mock data
// ---------------------------------------------------------------------------

fn demo_vm_list() -> Vec<VmSummary> {
    vec![
        VmSummary {
            id: "a1b2c3d4-1234-5678-abcd-000000000001".into(),
            name: "web-server-01".into(),
            state: "running".into(),
            cpus: 4,
            memory: "4096 MB".into(),
        },
        VmSummary {
            id: "a1b2c3d4-1234-5678-abcd-000000000002".into(),
            name: "db-primary".into(),
            state: "running".into(),
            cpus: 8,
            memory: "16384 MB".into(),
        },
        VmSummary {
            id: "a1b2c3d4-1234-5678-abcd-000000000003".into(),
            name: "dev-sandbox".into(),
            state: "stopped".into(),
            cpus: 2,
            memory: "2048 MB".into(),
        },
    ]
}

fn demo_vm_info(name: &str) -> VmInfo {
    VmInfo {
        id: "a1b2c3d4-1234-5678-abcd-000000000001".into(),
        name: name.to_string(),
        state: "running".into(),
        cpus: 4,
        memory_mb: 4096,
        disks: vec![DiskAttachment {
            path: format!("/var/lib/quantavirt/disks/{}.qcow2", name),
            format: "qcow2".into(),
            size_gb: 40.0,
            readonly: false,
        }],
        nics: vec![NicAttachment {
            mac: "52:54:00:12:34:56".into(),
            switch: "default".into(),
            model: "virtio-net".into(),
        }],
        created_at: "2025-12-15T10:30:00Z".into(),
        uptime_seconds: Some(86400 + 3661),
        pid: Some(12345),
        console_path: Some(format!("/var/run/quantavirt/{}/console.sock", name)),
        snapshots: vec![SnapshotInfo {
            name: "pre-upgrade".into(),
            created_at: "2025-12-20T08:00:00Z".into(),
            size_mb: 512,
        }],
    }
}
