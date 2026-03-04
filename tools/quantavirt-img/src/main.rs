//! QuantaVirt Disk Image Tool

use clap::{Parser, Subcommand};
use anyhow::Result;

#[derive(Parser)]
#[command(name = "quantavirt-img")]
#[command(about = "QuantaVirt Disk Image Tool")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    Create { path: String, size: String },
    Convert { input: String, output: String },
    Info { path: String },
    Resize { path: String, size: String },
    Encrypt { path: String },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Create { path, size } => println!("Creating {} with size {}", path, size),
        Commands::Convert { input, output } => println!("Converting {} to {}", input, output),
        Commands::Info { path } => println!("Info for {}", path),
        Commands::Resize { path, size } => println!("Resizing {} to {}", path, size),
        Commands::Encrypt { path } => println!("Encrypting {}", path),
    }
    Ok(())
}
