//! vm commands for QuantaVirt CLI

use clap::Subcommand;
use anyhow::Result;

#[derive(Subcommand)]
pub enum VmCommands {
    /// List all
    List,
    /// Show details
    Show { id: String },
}

pub async fn handle(cmd: VmCommands, api_url: &str) -> Result<()> {
    match cmd {
        VmCommands::List => {
            println!("Listing vm from {}", api_url);
            Ok(())
        }
        VmCommands::Show { id } => {
            println!("Showing vm {} from {}", id, api_url);
            Ok(())
        }
    }
}
