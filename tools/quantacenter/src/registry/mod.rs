// ===========================================================================
// QuantaCenter Image Registry
// File: tools/quantacenter/src/registry/mod.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// Central image repository for VM templates, ISOs, snapshots, and backups.
// Supports metadata management, tagging, and template-based VM creation.

use crate::db::registry::CreateImage;
use crate::db::Database;
use anyhow::Result;
use serde::Serialize;

/// Registry summary statistics.
#[derive(Debug, Serialize)]
pub struct RegistrySummary {
    pub total_images: i64,
    pub templates: i64,
    pub isos: i64,
    pub snapshots: i64,
    pub total_size_bytes: i64,
}

/// Get registry summary.
pub async fn get_summary(db: &Database) -> Result<RegistrySummary> {
    let all = db.list_images(None).await?;
    let templates = all.iter().filter(|i| i.image_type == "template").count() as i64;
    let isos = all.iter().filter(|i| i.image_type == "iso").count() as i64;
    let snapshots = all.iter().filter(|i| i.image_type == "snapshot").count() as i64;
    let total_size: i64 = all.iter().map(|i| i.size_bytes).sum();

    Ok(RegistrySummary {
        total_images: all.len() as i64,
        templates,
        isos,
        snapshots,
        total_size_bytes: total_size,
    })
}

/// Register a new image in the registry.
pub async fn register_image(
    db: &Database,
    name: &str,
    image_type: &str,
    format: &str,
    size_bytes: i64,
    description: Option<&str>,
) -> Result<crate::db::registry::Image> {
    let id = uuid::Uuid::new_v4().to_string();
    let req = CreateImage {
        name: name.to_string(),
        version: "1.0".to_string(),
        image_type: image_type.to_string(),
        format: format.to_string(),
        size_bytes,
        checksum: None,
        tags: "[]".to_string(),
        file_path: None,
        description: description.map(|s| s.to_string()),
    };
    db.insert_image(&id, &req).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_register_and_summary() {
        let db = Database::open_in_memory().await.unwrap();

        register_image(
            &db,
            "ubuntu-24.04",
            "template",
            "qcow2",
            2_000_000_000,
            Some("Ubuntu 24.04 base"),
        )
        .await
        .unwrap();
        register_image(&db, "debian-12.iso", "iso", "iso", 600_000_000, None)
            .await
            .unwrap();

        let summary = get_summary(&db).await.unwrap();
        assert_eq!(summary.total_images, 2);
        assert_eq!(summary.templates, 1);
        assert_eq!(summary.isos, 1);
        assert_eq!(summary.total_size_bytes, 2_600_000_000);
    }
}
