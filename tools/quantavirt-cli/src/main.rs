//! QuantaVirt CLI - Command Line Interface for QuantaVirt Hypervisor
//!
//! Provides comprehensive management of virtual machines, storage, networking,
//! post-quantum cryptographic operations, and system monitoring through the
//! QuantaVirt management API.

mod commands;

use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};

/// Output format for CLI responses.
#[derive(Debug, Clone, ValueEnum)]
pub enum OutputFormat {
    /// Human-readable table output
    Table,
    /// Machine-readable JSON output
    Json,
}

#[derive(Parser)]
#[command(name = "quantavirt")]
#[command(author = "Dyber, Inc.")]
#[command(version = "0.1.0")]
#[command(about = "QuantaVirt Hypervisor Management CLI", long_about = None)]
#[command(propagate_version = true)]
pub struct Cli {
    #[command(subcommand)]
    command: Commands,

    /// Management API endpoint URL
    #[arg(
        long,
        global = true,
        default_value = "unix:///var/run/quantavirt.sock",
        env = "QUANTAVIRT_API_URL"
    )]
    api_url: String,

    /// Output format
    #[arg(long, global = true, default_value = "table", value_enum)]
    format: OutputFormat,

    /// Enable verbose output
    #[arg(short, long, global = true, default_value_t = false)]
    verbose: bool,
}

#[derive(Subcommand)]
enum Commands {
    /// Virtual machine lifecycle management
    Vm {
        #[command(subcommand)]
        action: commands::vm::VmCommands,
    },
    /// Post-quantum cryptographic operations (QUAC100)
    Crypto {
        #[command(subcommand)]
        action: commands::crypto::CryptoCommands,
    },
    /// Storage and disk image management
    Storage {
        #[command(subcommand)]
        action: commands::storage::StorageCommands,
    },
    /// Virtual network and switch management
    Network {
        #[command(subcommand)]
        action: commands::network::NetworkCommands,
    },
    /// System information and health monitoring
    System {
        #[command(subcommand)]
        action: commands::system::SystemCommands,
    },
    /// QuantaCenter cluster management (multi-host)
    Cluster {
        #[command(subcommand)]
        action: commands::cluster::ClusterCommands,
    },
    /// High Availability management
    Ha {
        #[command(subcommand)]
        action: commands::ha::HaCommands,
    },
    /// Distributed Resource Scheduler (load balancing)
    Drs {
        #[command(subcommand)]
        action: commands::drs::DrsCommands,
    },
    /// Image registry management
    Image {
        #[command(subcommand)]
        action: commands::images::ImageCommands,
    },
    /// Infrastructure-as-Code stack management
    Stack {
        #[command(subcommand)]
        action: commands::stack::StackCommands,
    },
    /// Disaster Recovery management
    Dr {
        #[command(subcommand)]
        action: commands::dr::DrCommands,
    },
    /// QuantaSAN distributed storage management
    San {
        #[command(subcommand)]
        action: commands::san::SanCommands,
    },
    /// QuantaNet software-defined networking
    Net {
        #[command(subcommand)]
        action: commands::net::NetCommands,
    },
    /// Guest agent management
    Guest {
        #[command(subcommand)]
        action: commands::guest::GuestCommands,
    },
    /// Backup integration (CBT, snapshots) — Track A
    Backup {
        #[command(subcommand)]
        action: commands::backup::BackupCommands,
    },
    /// QuantaProtect native backup management — Track B
    Protect {
        #[command(subcommand)]
        action: commands::protect::ProtectCommands,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    if cli.verbose {
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .init();
    } else {
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::WARN)
            .init();
    }

    let ctx = commands::CliContext {
        api_url: cli.api_url,
        format: cli.format,
        verbose: cli.verbose,
    };

    match cli.command {
        Commands::Vm { action } => commands::vm::handle(action, &ctx).await,
        Commands::Crypto { action } => commands::crypto::handle(action, &ctx).await,
        Commands::Storage { action } => commands::storage::handle(action, &ctx).await,
        Commands::Network { action } => commands::network::handle(action, &ctx).await,
        Commands::System { action } => commands::system::handle(action, &ctx).await,
        Commands::Cluster { action } => commands::cluster::handle(action, &ctx).await,
        Commands::Ha { action } => commands::ha::handle(action, &ctx).await,
        Commands::Drs { action } => commands::drs::handle(action, &ctx).await,
        Commands::Image { action } => commands::images::handle(action, &ctx).await,
        Commands::Stack { action } => commands::stack::handle(action, &ctx).await,
        Commands::Dr { action } => commands::dr::handle(action, &ctx).await,
        Commands::San { action } => commands::san::handle(action, &ctx).await,
        Commands::Net { action } => commands::net::handle(action, &ctx).await,
        Commands::Guest { action } => commands::guest::handle(action, &ctx).await,
        Commands::Backup { action } => commands::backup::handle(action, &ctx).await,
        Commands::Protect { action } => commands::protect::handle(action, &ctx).await,
    }
}
