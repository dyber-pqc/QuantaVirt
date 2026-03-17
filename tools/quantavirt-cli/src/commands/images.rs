//! Image registry management commands.

use anyhow::{Context, Result};
use clap::Subcommand;
use serde::{Deserialize, Serialize};
use tabled::{Table, Tabled};

use super::{print_demo_warning, CliContext, OutputFormat};

#[derive(Debug, Serialize, Deserialize)]
pub struct Image {
    pub id: String,
    pub name: String,
    pub version: String,
    pub image_type: String,
    pub format: String,
    pub size_bytes: i64,
    pub checksum: Option<String>,
    pub tags: String,
    pub description: Option<String>,
    pub created_at: String,
}

#[derive(Tabled)]
struct ImageRow {
    #[tabled(rename = "ID")]
    id: String,
    #[tabled(rename = "NAME")]
    name: String,
    #[tabled(rename = "TYPE")]
    image_type: String,
    #[tabled(rename = "FORMAT")]
    format: String,
    #[tabled(rename = "SIZE")]
    size: String,
    #[tabled(rename = "VERSION")]
    version: String,
}

#[derive(Subcommand)]
pub enum ImageCommands {
    /// List all images in the registry
    List,
    /// Register a new image
    Register {
        /// Image name
        #[arg(long)]
        name: String,
        /// Image type (template, iso, snapshot)
        #[arg(long, default_value = "template")]
        image_type: String,
        /// Image format (qcow2, iso, raw)
        #[arg(long, default_value = "qcow2")]
        format: String,
        /// Image size in bytes
        #[arg(long, default_value = "0")]
        size: i64,
        /// Description
        #[arg(long)]
        description: Option<String>,
    },
    /// Delete an image
    Delete {
        /// Image ID
        id: String,
    },
}

pub async fn handle(cmd: ImageCommands, ctx: &CliContext) -> Result<()> {
    match cmd {
        ImageCommands::List => handle_list(ctx).await,
        ImageCommands::Register {
            name,
            image_type,
            format,
            size,
            description,
        } => {
            handle_register(
                ctx,
                &name,
                &image_type,
                &format,
                size,
                description.as_deref(),
            )
            .await
        }
        ImageCommands::Delete { id } => handle_delete(ctx, &id).await,
    }
}

fn http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .timeout(std::time::Duration::from_secs(10))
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

fn format_size(bytes: i64) -> String {
    if bytes >= 1_073_741_824 {
        format!("{:.1} GB", bytes as f64 / 1_073_741_824.0)
    } else if bytes >= 1_048_576 {
        format!("{:.1} MB", bytes as f64 / 1_048_576.0)
    } else if bytes >= 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{} B", bytes)
    }
}

async fn handle_list(ctx: &CliContext) -> Result<()> {
    let base = center_url(ctx);
    let url = format!("{}/api/v1/images", base);

    let images: Vec<Image> = match http_client().get(&url).send().await {
        Ok(resp) => resp.json().await.context("Failed to parse images")?,
        Err(_) => {
            print_demo_warning();
            vec![Image {
                id: "img-001".into(),
                name: "ubuntu-24.04".into(),
                version: "1.0".into(),
                image_type: "template".into(),
                format: "qcow2".into(),
                size_bytes: 2_000_000_000,
                checksum: None,
                tags: "[]".into(),
                description: Some("Ubuntu 24.04 LTS".into()),
                created_at: "2026-03-11T10:00:00Z".into(),
            }]
        }
    };

    match ctx.format {
        OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&images)?),
        OutputFormat::Table => {
            if images.is_empty() {
                println!("No images in registry.");
                return Ok(());
            }
            let rows: Vec<ImageRow> = images
                .iter()
                .map(|i| ImageRow {
                    id: i.id[..8.min(i.id.len())].into(),
                    name: i.name.clone(),
                    image_type: i.image_type.clone(),
                    format: i.format.clone(),
                    size: format_size(i.size_bytes),
                    version: i.version.clone(),
                })
                .collect();
            println!("{}", Table::new(&rows));
        }
    }
    Ok(())
}

async fn handle_register(
    ctx: &CliContext,
    name: &str,
    image_type: &str,
    format: &str,
    size: i64,
    description: Option<&str>,
) -> Result<()> {
    let base = center_url(ctx);
    let url = format!("{}/api/v1/images", base);

    let body = serde_json::json!({
        "name": name,
        "image_type": image_type,
        "format": format,
        "size_bytes": size,
        "description": description,
    });

    match http_client().post(&url).json(&body).send().await {
        Ok(resp) if resp.status().is_success() => {
            let image: Image = resp.json().await?;
            super::print_success(&format!("Image '{}' registered ({})", image.name, image.id));
        }
        Ok(resp) => {
            let body = resp.text().await.unwrap_or_default();
            super::print_error(&format!("Failed to register image: {}", body));
        }
        Err(_) => {
            print_demo_warning();
            super::print_success(&format!("Image '{}' registered (demo)", name));
        }
    }
    Ok(())
}

async fn handle_delete(ctx: &CliContext, id: &str) -> Result<()> {
    let base = center_url(ctx);
    let url = format!("{}/api/v1/images/{}", base, id);

    match http_client().delete(&url).send().await {
        Ok(resp) if resp.status().is_success() => {
            super::print_success(&format!("Image '{}' deleted", id));
        }
        _ => {
            print_demo_warning();
            super::print_success(&format!("Image '{}' deleted (demo)", id));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn image_deserializes() {
        let json = r#"{"id":"i1","name":"test","version":"1.0","image_type":"template","format":"qcow2","size_bytes":100,"checksum":null,"tags":"[]","description":null,"created_at":"2026-01-01"}"#;
        let img: Image = serde_json::from_str(json).unwrap();
        assert_eq!(img.name, "test");
    }

    #[test]
    fn format_size_works() {
        assert_eq!(format_size(500), "500 B");
        assert_eq!(format_size(1_048_576), "1.0 MB");
        assert_eq!(format_size(2_147_483_648), "2.0 GB");
    }
}
