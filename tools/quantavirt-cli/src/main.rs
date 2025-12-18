//! QuantaVirt CLI - Command Line Interface for QuantaVirt Hypervisor

mod commands;

use clap::{Parser, Subcommand};
use anyhow::Result;

#[derive(Parser)]
#[command(name = "quantavirt")]
#[command(author = "Dyber, Inc.")]
#[command(version = "0.1.0")]
#[command(about = "QuantaVirt Hypervisor Management CLI", long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
    
    /// API endpoint URL
    #[arg(short, long, default_value = "http://localhost:8080")]
    api_url: String,
}

#[derive(Subcommand)]
enum Commands {
    /// Virtual Machine operations
    Vm {
        #[command(subcommand)]
        action: commands::vm::VmCommands,
    },
    /// Storage operations
    Storage {
        #[command(subcommand)]
        action: commands::storage::StorageCommands,
    },
    /// Network operations
    Network {
        #[command(subcommand)]
        action: commands::network::NetworkCommands,
    },
    /// Cryptography operations
    Crypto {
        #[command(subcommand)]
        action: commands::crypto::CryptoCommands,
    },
    /// System operations
    System {
        #[command(subcommand)]
        action: commands::system::SystemCommands,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::init();
    let cli = Cli::parse();
    
    match cli.command {
        Commands::Vm { action } => commands::vm::handle(action, &cli.api_url).await,
        Commands::Storage { action } => commands::storage::handle(action, &cli.api_url).await,
        Commands::Network { action } => commands::network::handle(action, &cli.api_url).await,
        Commands::Crypto { action } => commands::crypto::handle(action, &cli.api_url).await,
        Commands::System { action } => commands::system::handle(action, &cli.api_url).await,
    }
}
