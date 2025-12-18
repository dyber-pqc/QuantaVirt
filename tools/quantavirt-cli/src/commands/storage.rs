//! storage commands for QuantaVirt CLI

use clap::Subcommand;
use anyhow::Result;

#[derive(Subcommand)]
pub enum StorageCommands {
    /// List all
    List,
    /// Show details
    Show { id: String },
}

pub async fn handle(cmd: StorageCommands, api_url: &str) -> Result<()> {
    match cmd {
        StorageCommands::List => {
            println!("Listing storage from {}", api_url);
            Ok(())
        }
        StorageCommands::Show { id } => {
            println!("Showing storage {} from {}", id, api_url);
            Ok(())
        }
    }
}
