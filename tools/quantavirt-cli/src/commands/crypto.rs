//! crypto commands for QuantaVirt CLI

use clap::Subcommand;
use anyhow::Result;

#[derive(Subcommand)]
pub enum CryptoCommands {
    /// List all
    List,
    /// Show details
    Show { id: String },
}

pub async fn handle(cmd: CryptoCommands, api_url: &str) -> Result<()> {
    match cmd {
        CryptoCommands::List => {
            println!("Listing crypto from {}", api_url);
            Ok(())
        }
        CryptoCommands::Show { id } => {
            println!("Showing crypto {} from {}", id, api_url);
            Ok(())
        }
    }
}
