//! network commands for QuantaVirt CLI

use clap::Subcommand;
use anyhow::Result;

#[derive(Subcommand)]
pub enum NetworkCommands {
    /// List all
    List,
    /// Show details
    Show { id: String },
}

pub async fn handle(cmd: NetworkCommands, api_url: &str) -> Result<()> {
    match cmd {
        NetworkCommands::List => {
            println!("Listing network from {}", api_url);
            Ok(())
        }
        NetworkCommands::Show { id } => {
            println!("Showing network {} from {}", id, api_url);
            Ok(())
        }
    }
}
