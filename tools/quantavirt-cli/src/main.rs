//! QuantaVirt CLI - Command Line Interface for QuantaVirt Hypervisor
//!
//! Provides comprehensive management of virtual machines, storage, networking,
//! post-quantum cryptographic operations, and system monitoring through the
//! QuantaVirt management API.

mod commands;
mod tls;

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
#[command(version)]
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

    /// Trust the server certificate with this SHA-256 fingerprint (for
    /// QuantaCenter's self-signed certificate; see `quantavirt tls fingerprint`).
    /// Repeat or comma-separate to allow several.
    #[arg(
        long = "tls-pin",
        global = true,
        env = "QUANTAVIRT_TLS_PIN",
        value_delimiter = ',',
        value_name = "SHA256"
    )]
    tls_pin: Vec<String>,

    /// PEM file of CA certificates to trust in addition to the system roots
    #[arg(long, global = true, env = "QUANTAVIRT_CA_CERT", value_name = "FILE")]
    ca_cert: Option<std::path::PathBuf>,

    /// Do not verify the server's TLS certificate (insecure; for testing only)
    #[arg(long, global = true, env = "QUANTAVIRT_INSECURE")]
    insecure: bool,

    /// Show sample data when the management API cannot be reached, instead
    /// of failing (for demos and documentation only)
    #[arg(long, global = true, env = "QUANTAVIRT_DEMO")]
    demo: bool,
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
    /// Live migration between hosts (QuantaCenter)
    Migrate {
        #[command(subcommand)]
        action: commands::migrate::MigrateCommands,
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
    /// TLS certificate tools (fingerprints for --tls-pin)
    Tls {
        #[command(subcommand)]
        action: TlsCommands,
    },
}

#[derive(Subcommand)]
enum TlsCommands {
    /// Show the SHA-256 fingerprint of the certificate a server presents.
    /// Compare it with the one QuantaCenter logs at startup before pinning it.
    Fingerprint {
        /// Server URL (default: the QuantaCenter URL from --api-url)
        url: Option<String>,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    tls::init(cli.ca_cert.clone(), &cli.tls_pin, cli.insecure)?;
    commands::set_demo_mode(cli.demo);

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

    let result = run(cli.command, &ctx).await;
    if let Err(e) = &result {
        if tls::is_certificate_error(e) {
            eprintln!("{}", tls::CERTIFICATE_HINT);
        }
    }
    result
}

async fn run(command: Commands, ctx: &commands::CliContext) -> Result<()> {
    match command {
        Commands::Vm { action } => commands::vm::handle(action, ctx).await,
        Commands::Crypto { action } => commands::crypto::handle(action, ctx).await,
        Commands::Storage { action } => commands::storage::handle(action, ctx).await,
        Commands::Network { action } => commands::network::handle(action, ctx).await,
        Commands::System { action } => commands::system::handle(action, ctx).await,
        Commands::Cluster { action } => commands::cluster::handle(action, ctx).await,
        Commands::Ha { action } => commands::ha::handle(action, ctx).await,
        Commands::Migrate { action } => commands::migrate::handle(action, ctx).await,
        Commands::Drs { action } => commands::drs::handle(action, ctx).await,
        Commands::Image { action } => commands::images::handle(action, ctx).await,
        Commands::Stack { action } => commands::stack::handle(action, ctx).await,
        Commands::Dr { action } => commands::dr::handle(action, ctx).await,
        Commands::San { action } => commands::san::handle(action, ctx).await,
        Commands::Net { action } => commands::net::handle(action, ctx).await,
        Commands::Guest { action } => commands::guest::handle(action, ctx).await,
        Commands::Backup { action } => commands::backup::handle(action, ctx).await,
        Commands::Protect { action } => commands::protect::handle(action, ctx).await,
        Commands::Tls { action } => match action {
            TlsCommands::Fingerprint { url } => {
                let url = url.unwrap_or_else(|| commands::center_url(ctx));
                let fp = tls::fetch_fingerprint(&url).await?;
                println!("{}", quantavirt_tls::format_fingerprint(&fp));
                eprintln!(
                    "Check this against the fingerprint QuantaCenter logs at startup, then \
                     pass it with --tls-pin or QUANTAVIRT_TLS_PIN."
                );
                Ok(())
            }
        },
    }
}
