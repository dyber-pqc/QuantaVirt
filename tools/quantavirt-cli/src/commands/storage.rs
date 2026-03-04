//! Storage and disk image management commands for QuantaVirt CLI.
//!
//! Provides subcommands for listing storage backends, creating disk images,
//! attaching/detaching disks to VMs, and inspecting disk image metadata.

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
pub enum DiskFormat {
    Raw,
    Qcow2,
}

impl std::fmt::Display for DiskFormat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DiskFormat::Raw => write!(f, "raw"),
            DiskFormat::Qcow2 => write!(f, "qcow2"),
        }
    }
}

#[derive(Debug, Tabled, Serialize, Deserialize)]
pub struct StorageEntry {
    #[tabled(rename = "PATH")]
    pub path: String,
    #[tabled(rename = "FORMAT")]
    pub format: String,
    #[tabled(rename = "SIZE")]
    pub size: String,
    #[tabled(rename = "USED")]
    pub used: String,
    #[tabled(rename = "ATTACHED TO")]
    pub attached_to: String,
    #[tabled(rename = "STATUS")]
    pub status: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct DiskImageInfo {
    pub path: String,
    pub format: String,
    pub virtual_size_gb: f64,
    pub actual_size_gb: f64,
    pub cluster_size: u64,
    pub encrypted: bool,
    pub snapshots: Vec<String>,
    pub backing_file: Option<String>,
    pub dirty_flag: bool,
}

#[derive(Debug, Serialize)]
pub struct CreateDiskRequest {
    pub path: String,
    pub format: String,
    pub size: String,
}

#[derive(Debug, Serialize)]
pub struct AttachDiskRequest {
    pub vm_name: String,
    pub disk_path: String,
}

// ---------------------------------------------------------------------------
// CLI subcommands
// ---------------------------------------------------------------------------

#[derive(Subcommand)]
pub enum StorageCommands {
    /// List all storage backends and attached disks
    List,

    /// Create a new disk image
    Create {
        /// Disk image format
        #[arg(long, value_enum)]
        format: DiskFormat,

        /// Disk size (e.g. 10G, 500M)
        #[arg(long)]
        size: String,

        /// Output file path
        path: String,
    },

    /// Attach a disk image to a virtual machine
    Attach {
        /// Target VM name
        vm_name: String,

        /// Path to disk image
        #[arg(long)]
        disk: String,
    },

    /// Detach a disk image from a virtual machine
    Detach {
        /// Target VM name
        vm_name: String,

        /// Path to disk image
        #[arg(long)]
        disk: String,
    },

    /// Display detailed disk image information
    Info {
        /// Path to disk image
        path: String,
    },
}

// ---------------------------------------------------------------------------
// Handler
// ---------------------------------------------------------------------------

pub async fn handle(cmd: StorageCommands, ctx: &CliContext) -> Result<()> {
    let client = ApiClient::new(&ctx.api_url);
    let reachable = client.is_reachable().await;

    match cmd {
        StorageCommands::List => handle_list(ctx, &client, reachable).await,
        StorageCommands::Create { format, size, path } => {
            handle_create(ctx, &client, reachable, format, &size, &path).await
        }
        StorageCommands::Attach { vm_name, disk } => {
            handle_attach(ctx, &client, reachable, &vm_name, &disk).await
        }
        StorageCommands::Detach { vm_name, disk } => {
            handle_detach(ctx, &client, reachable, &vm_name, &disk).await
        }
        StorageCommands::Info { path } => handle_info(ctx, &client, reachable, &path).await,
    }
}

// ---------------------------------------------------------------------------
// Subcommand implementations
// ---------------------------------------------------------------------------

async fn handle_list(ctx: &CliContext, client: &ApiClient, reachable: bool) -> Result<()> {
    let entries: Vec<StorageEntry> = if reachable {
        let resp = client
            .get::<Vec<StorageEntry>>("/api/v1/storage")
            .await
            .context("Failed to list storage")?;
        resp.data.unwrap_or_default()
    } else {
        print_demo_warning();
        demo_storage_list()
    };

    match ctx.format {
        OutputFormat::Json => {
            println!("{}", serde_json::to_string_pretty(&entries)?);
        }
        OutputFormat::Table => {
            if entries.is_empty() {
                println!("No storage entries found.");
            } else {
                let table = Table::new(&entries).to_string();
                println!("{}", table);
                println!("\n{} disk(s) total", entries.len());
            }
        }
    }
    Ok(())
}

async fn handle_create(
    ctx: &CliContext,
    client: &ApiClient,
    reachable: bool,
    format: DiskFormat,
    size: &str,
    path: &str,
) -> Result<()> {
    if reachable {
        let req = CreateDiskRequest {
            path: path.to_string(),
            format: format.to_string(),
            size: size.to_string(),
        };
        let resp = client
            .post::<_, serde_json::Value>("/api/v1/storage", &req)
            .await
            .context("Failed to create disk image")?;

        if resp.success {
            print_success(&format!("Disk image '{}' created", path));
        } else {
            print_error(&format!(
                "Failed to create disk: {}",
                resp.error.unwrap_or_else(|| "unknown error".into())
            ));
        }
    } else {
        print_demo_warning();
        print_success(&format!("Disk image '{}' created (demo)", path));
    }

    match ctx.format {
        OutputFormat::Json => {
            let info = serde_json::json!({
                "path": path,
                "format": format.to_string(),
                "size": size,
                "status": "created"
            });
            println!("{}", serde_json::to_string_pretty(&info)?);
        }
        OutputFormat::Table => {
            println!("  Path:   {}", path);
            println!("  Format: {}", format);
            println!("  Size:   {}", size);
        }
    }
    Ok(())
}

async fn handle_attach(
    _ctx: &CliContext,
    client: &ApiClient,
    reachable: bool,
    vm_name: &str,
    disk: &str,
) -> Result<()> {
    if reachable {
        let req = AttachDiskRequest {
            vm_name: vm_name.to_string(),
            disk_path: disk.to_string(),
        };
        let resp = client
            .post::<_, serde_json::Value>(
                &format!("/api/v1/vms/{}/disks", vm_name),
                &req,
            )
            .await
            .context("Failed to attach disk")?;

        if resp.success {
            print_success(&format!("Disk '{}' attached to VM '{}'", disk, vm_name));
        } else {
            print_error(&format!(
                "Failed to attach disk: {}",
                resp.error.unwrap_or_else(|| "unknown error".into())
            ));
        }
    } else {
        print_demo_warning();
        print_success(&format!(
            "Disk '{}' attached to VM '{}' (demo)",
            disk, vm_name
        ));
    }
    Ok(())
}

async fn handle_detach(
    _ctx: &CliContext,
    client: &ApiClient,
    reachable: bool,
    vm_name: &str,
    disk: &str,
) -> Result<()> {
    if reachable {
        let body = serde_json::json!({ "disk_path": disk });
        let resp = client
            .post::<_, serde_json::Value>(
                &format!("/api/v1/vms/{}/disks/detach", vm_name),
                &body,
            )
            .await
            .context("Failed to detach disk")?;

        if resp.success {
            print_success(&format!("Disk '{}' detached from VM '{}'", disk, vm_name));
        } else {
            print_error(&format!(
                "Failed to detach disk: {}",
                resp.error.unwrap_or_else(|| "unknown error".into())
            ));
        }
    } else {
        print_demo_warning();
        print_success(&format!(
            "Disk '{}' detached from VM '{}' (demo)",
            disk, vm_name
        ));
    }
    Ok(())
}

async fn handle_info(ctx: &CliContext, client: &ApiClient, reachable: bool, path: &str) -> Result<()> {
    let info: DiskImageInfo = if reachable {
        let encoded = urlencoding_encode(path);
        let resp = client
            .get::<DiskImageInfo>(&format!("/api/v1/storage/info?path={}", encoded))
            .await
            .context("Failed to get disk info")?;
        resp.data
            .ok_or_else(|| anyhow::anyhow!("Disk image '{}' not found", path))?
    } else {
        print_demo_warning();
        demo_disk_info(path)
    };

    match ctx.format {
        OutputFormat::Json => {
            println!("{}", serde_json::to_string_pretty(&info)?);
        }
        OutputFormat::Table => {
            println!("{}", "Disk Image Details".bold().underline());
            println!("  Path:           {}", info.path);
            println!("  Format:         {}", info.format);
            println!("  Virtual size:   {:.2} GB", info.virtual_size_gb);
            println!("  Actual size:    {:.2} GB", info.actual_size_gb);
            println!("  Cluster size:   {} bytes", info.cluster_size);
            println!(
                "  Encrypted:      {}",
                if info.encrypted { "yes" } else { "no" }
            );
            println!(
                "  Dirty flag:     {}",
                if info.dirty_flag {
                    "yes".red().to_string()
                } else {
                    "no".green().to_string()
                }
            );
            if let Some(ref backing) = info.backing_file {
                println!("  Backing file:   {}", backing);
            }
            if !info.snapshots.is_empty() {
                println!("\n  {}", "Snapshots:".bold());
                for s in &info.snapshots {
                    println!("    - {}", s);
                }
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Minimal percent-encoding for path query parameters.
fn urlencoding_encode(s: &str) -> String {
    s.replace('%', "%25")
        .replace(' ', "%20")
        .replace('/', "%2F")
        .replace('?', "%3F")
        .replace('#', "%23")
        .replace('&', "%26")
}

// ---------------------------------------------------------------------------
// Demo / mock data
// ---------------------------------------------------------------------------

fn demo_storage_list() -> Vec<StorageEntry> {
    vec![
        StorageEntry {
            path: "/var/lib/quantavirt/disks/web-server-01.qcow2".into(),
            format: "qcow2".into(),
            size: "40 GB".into(),
            used: "12.4 GB".into(),
            attached_to: "web-server-01".into(),
            status: "active".into(),
        },
        StorageEntry {
            path: "/var/lib/quantavirt/disks/db-primary.qcow2".into(),
            format: "qcow2".into(),
            size: "200 GB".into(),
            used: "87.2 GB".into(),
            attached_to: "db-primary".into(),
            status: "active".into(),
        },
        StorageEntry {
            path: "/var/lib/quantavirt/disks/dev-sandbox.raw".into(),
            format: "raw".into(),
            size: "20 GB".into(),
            used: "20 GB".into(),
            attached_to: "dev-sandbox".into(),
            status: "detached".into(),
        },
    ]
}

fn demo_disk_info(path: &str) -> DiskImageInfo {
    DiskImageInfo {
        path: path.to_string(),
        format: "qcow2".into(),
        virtual_size_gb: 40.0,
        actual_size_gb: 12.4,
        cluster_size: 65536,
        encrypted: false,
        snapshots: vec!["pre-upgrade".into()],
        backing_file: None,
        dirty_flag: false,
    }
}
