//! system commands for QuantaVirt CLI

use clap::Subcommand;
use anyhow::Result;

#[derive(Subcommand)]
pub enum SystemCommands {
    /// List all
    List,
    /// Show details
    Show { id: String },
}

pub async fn handle(cmd: SystemCommands, api_url: &str) -> Result<()> {
    match cmd {
        SystemCommands::List => {
            println!("Listing system from {}", api_url);
            Ok(())
        }
        SystemCommands::Show { id } => {
            println!("Showing system {} from {}", id, api_url);
            Ok(())
        }
    }
}
