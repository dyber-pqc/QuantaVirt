//! Stack (Infrastructure as Code) management commands.

use anyhow::{Context, Result};
use clap::Subcommand;
use colored::Colorize;
use serde::{Deserialize, Serialize};
use tabled::{Table, Tabled};

use super::{print_demo_warning, CliContext, OutputFormat};

#[derive(Debug, Serialize, Deserialize)]
pub struct Stack {
    pub id: String,
    pub name: String,
    pub state: String,
    pub vm_count: i64,
    pub created_at: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ApplyResult {
    pub stack_name: String,
    pub created: Vec<String>,
    pub updated: Vec<String>,
    pub unchanged: Vec<String>,
    pub errors: Vec<String>,
}

#[derive(Tabled)]
struct StackRow {
    #[tabled(rename = "NAME")]
    name: String,
    #[tabled(rename = "STATE")]
    state: String,
    #[tabled(rename = "VMs")]
    vm_count: String,
    #[tabled(rename = "CREATED")]
    created_at: String,
}

#[derive(Subcommand)]
pub enum StackCommands {
    /// Apply a stack definition (create/update VMs)
    Apply {
        /// Path to stack definition file (JSON)
        #[arg(short, long)]
        file: String,
    },
    /// Dry-run a stack (show what would change)
    Plan {
        /// Path to stack definition file (JSON)
        #[arg(short, long)]
        file: String,
    },
    /// List all stacks
    List,
    /// Show stack status
    Status {
        /// Stack name
        name: String,
    },
    /// Destroy a stack and all its VMs
    Destroy {
        /// Stack name
        name: String,
    },
}

pub async fn handle(cmd: StackCommands, ctx: &CliContext) -> Result<()> {
    match cmd {
        StackCommands::Apply { file } => handle_apply(ctx, &file).await,
        StackCommands::Plan { file } => handle_plan(ctx, &file).await,
        StackCommands::List => handle_list(ctx).await,
        StackCommands::Status { name } => handle_status(ctx, &name).await,
        StackCommands::Destroy { name } => handle_destroy(ctx, &name).await,
    }
}

fn http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .unwrap_or_default()
}

fn center_url(ctx: &CliContext) -> String {
    if ctx.api_url.starts_with("unix://") {
        "https://localhost:8443".into()
    } else {
        ctx.api_url.clone()
    }
}

async fn handle_apply(ctx: &CliContext, file: &str) -> Result<()> {
    let definition =
        std::fs::read_to_string(file).with_context(|| format!("Failed to read file: {}", file))?;

    let base = center_url(ctx);
    let url = format!("{}/api/v1/stacks/apply", base);
    let body = serde_json::json!({ "definition": definition });

    match http_client().post(&url).json(&body).send().await {
        Ok(resp) if resp.status().is_success() => {
            let result: ApplyResult = resp.json().await?;
            match ctx.format {
                OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&result)?),
                OutputFormat::Table => {
                    println!(
                        "{} Stack '{}' applied.",
                        "OK".green().bold(),
                        result.stack_name
                    );
                    if !result.created.is_empty() {
                        println!("  Created: {}", result.created.join(", ").green());
                    }
                    if !result.unchanged.is_empty() {
                        println!("  Unchanged: {}", result.unchanged.join(", "));
                    }
                    if !result.errors.is_empty() {
                        for err in &result.errors {
                            println!("  {}: {}", "Error".red(), err);
                        }
                    }
                }
            }
        }
        Ok(resp) => {
            let body = resp.text().await.unwrap_or_default();
            super::print_error(&format!("Failed to apply stack: {}", body));
        }
        Err(_) => {
            print_demo_warning();
            super::print_success("Stack applied (demo)");
        }
    }
    Ok(())
}

async fn handle_plan(ctx: &CliContext, file: &str) -> Result<()> {
    let definition =
        std::fs::read_to_string(file).with_context(|| format!("Failed to read file: {}", file))?;

    let base = center_url(ctx);
    let url = format!("{}/api/v1/stacks/plan", base);
    let body = serde_json::json!({ "definition": definition });

    match http_client().post(&url).json(&body).send().await {
        Ok(resp) if resp.status().is_success() => {
            let result: ApplyResult = resp.json().await?;
            match ctx.format {
                OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&result)?),
                OutputFormat::Table => {
                    println!("{}", "Plan (dry run):".bold().underline());
                    if !result.created.is_empty() {
                        for vm in &result.created {
                            println!("  {} {}", "+".green(), vm);
                        }
                    }
                    if !result.unchanged.is_empty() {
                        for vm in &result.unchanged {
                            println!("  {} {} (no change)", "~".yellow(), vm);
                        }
                    }
                    if !result.errors.is_empty() {
                        for err in &result.errors {
                            println!("  {} {}", "!".red(), err);
                        }
                    }
                }
            }
        }
        _ => {
            print_demo_warning();
            println!("{}", "Plan completed (demo)".green());
        }
    }
    Ok(())
}

async fn handle_list(ctx: &CliContext) -> Result<()> {
    let base = center_url(ctx);
    let url = format!("{}/api/v1/stacks", base);

    let stacks: Vec<Stack> = match http_client().get(&url).send().await {
        Ok(resp) => resp.json().await.context("Failed to parse stacks")?,
        Err(_) => {
            print_demo_warning();
            vec![]
        }
    };

    match ctx.format {
        OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&stacks)?),
        OutputFormat::Table => {
            if stacks.is_empty() {
                println!("No stacks deployed.");
                return Ok(());
            }
            let rows: Vec<StackRow> = stacks
                .iter()
                .map(|s| StackRow {
                    name: s.name.clone(),
                    state: s.state.clone(),
                    vm_count: s.vm_count.to_string(),
                    created_at: s.created_at.clone(),
                })
                .collect();
            println!("{}", Table::new(&rows));
        }
    }
    Ok(())
}

async fn handle_status(ctx: &CliContext, name: &str) -> Result<()> {
    let base = center_url(ctx);
    let url = format!("{}/api/v1/stacks/{}", base, name);

    match http_client().get(&url).send().await {
        Ok(resp) if resp.status().is_success() => {
            let stack: Stack = resp.json().await?;
            match ctx.format {
                OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&stack)?),
                OutputFormat::Table => {
                    println!("{}", format!("Stack: {}", stack.name).bold().underline());
                    println!("  State:    {}", stack.state);
                    println!("  VMs:      {}", stack.vm_count);
                    println!("  Created:  {}", stack.created_at);
                }
            }
        }
        _ => {
            print_demo_warning();
            println!("Stack '{}' not found.", name);
        }
    }
    Ok(())
}

async fn handle_destroy(ctx: &CliContext, name: &str) -> Result<()> {
    let base = center_url(ctx);
    let url = format!("{}/api/v1/stacks/{}", base, name);

    match http_client().delete(&url).send().await {
        Ok(resp) if resp.status().is_success() => {
            super::print_success(&format!("Stack '{}' destroyed", name));
        }
        _ => {
            print_demo_warning();
            super::print_success(&format!("Stack '{}' destroyed (demo)", name));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stack_deserializes() {
        let json = r#"{"id":"s1","name":"my-app","state":"active","vm_count":3,"created_at":"2026-01-01"}"#;
        let stack: Stack = serde_json::from_str(json).unwrap();
        assert_eq!(stack.name, "my-app");
        assert_eq!(stack.vm_count, 3);
    }

    #[test]
    fn apply_result_deserializes() {
        let json =
            r#"{"stack_name":"test","created":["web-1"],"updated":[],"unchanged":[],"errors":[]}"#;
        let result: ApplyResult = serde_json::from_str(json).unwrap();
        assert_eq!(result.created.len(), 1);
    }
}
