// ===========================================================================
// QuantaCenter Image Registry Database Operations
// File: tools/quantacenter/src/db/registry.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================

use super::Database;
use anyhow::Result;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Image {
    pub id: String,
    pub name: String,
    pub version: String,
    pub image_type: String,
    pub format: String,
    pub size_bytes: i64,
    pub checksum: Option<String>,
    pub tags: String,
    pub file_path: Option<String>,
    pub description: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Deserialize)]
pub struct CreateImage {
    pub name: String,
    #[serde(default = "default_version")]
    pub version: String,
    #[serde(default = "default_image_type")]
    pub image_type: String,
    #[serde(default = "default_format")]
    pub format: String,
    #[serde(default)]
    pub size_bytes: i64,
    pub checksum: Option<String>,
    #[serde(default = "default_tags")]
    pub tags: String,
    pub file_path: Option<String>,
    pub description: Option<String>,
}

fn default_version() -> String {
    "1.0".to_string()
}
fn default_image_type() -> String {
    "template".to_string()
}
fn default_format() -> String {
    "qcow2".to_string()
}
fn default_tags() -> String {
    "[]".to_string()
}

fn map_image(row: &tokio_postgres::Row) -> Image {
    Image {
        id: row.get(0),
        name: row.get(1),
        version: row.get(2),
        image_type: row.get(3),
        format: row.get(4),
        size_bytes: row.get(5),
        checksum: row.get(6),
        tags: row.get(7),
        file_path: row.get(8),
        description: row.get(9),
        created_at: row.get(10),
        updated_at: row.get(11),
    }
}

impl Database {
    /// Insert an image record.
    pub async fn insert_image(&self, id: &str, img: &CreateImage) -> Result<Image> {
        let client = self.pool.get().await?;
        client
            .execute(
                "INSERT INTO images (id, name, version, image_type, format, size_bytes, \
             checksum, tags, file_path, description) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
                &[
                    &id,
                    &img.name,
                    &img.version,
                    &img.image_type,
                    &img.format,
                    &img.size_bytes,
                    &img.checksum as &(dyn tokio_postgres::types::ToSql + Sync),
                    &img.tags,
                    &img.file_path as &(dyn tokio_postgres::types::ToSql + Sync),
                    &img.description as &(dyn tokio_postgres::types::ToSql + Sync),
                ],
            )
            .await?;
        self.get_image(id).await
    }

    /// Get an image by ID.
    pub async fn get_image(&self, id: &str) -> Result<Image> {
        let client = self.pool.get().await?;
        let row = client
            .query_one(
                "SELECT id, name, version, image_type, format, size_bytes, checksum, \
             tags, file_path, description, created_at, updated_at \
             FROM images WHERE id = $1",
                &[&id],
            )
            .await?;
        Ok(map_image(&row))
    }

    /// List all images.
    pub async fn list_images(&self, image_type: Option<&str>) -> Result<Vec<Image>> {
        let client = self.pool.get().await?;
        let rows = match image_type {
            Some(t) => {
                client
                    .query(
                        "SELECT id, name, version, image_type, format, size_bytes, checksum, \
                     tags, file_path, description, created_at, updated_at \
                     FROM images WHERE image_type = $1 ORDER BY name",
                        &[&t],
                    )
                    .await?
            }
            None => {
                client
                    .query(
                        "SELECT id, name, version, image_type, format, size_bytes, checksum, \
                     tags, file_path, description, created_at, updated_at \
                     FROM images ORDER BY name",
                        &[],
                    )
                    .await?
            }
        };
        Ok(rows.iter().map(map_image).collect())
    }

    /// List images with pagination.
    pub async fn list_images_paged(
        &self,
        image_type: Option<&str>,
        page: &super::pagination::PaginationParams,
    ) -> Result<super::pagination::PaginatedResponse<Image>> {
        let client = self.pool.get().await?;
        let limit = page.limit();
        let offset = page.offset();
        let (total, rows) = match image_type {
            Some(t) => {
                let total: i64 = client
                    .query_one("SELECT COUNT(*) FROM images WHERE image_type = $1", &[&t])
                    .await?
                    .get(0);
                let rows = client
                    .query(
                        "SELECT id, name, version, image_type, format, size_bytes, checksum, \
                     tags, file_path, description, created_at, updated_at \
                     FROM images WHERE image_type = $1 ORDER BY name LIMIT $2 OFFSET $3",
                        &[&t, &limit, &offset],
                    )
                    .await?;
                (total, rows)
            }
            None => {
                let total: i64 = client
                    .query_one("SELECT COUNT(*) FROM images", &[])
                    .await?
                    .get(0);
                let rows = client
                    .query(
                        "SELECT id, name, version, image_type, format, size_bytes, checksum, \
                     tags, file_path, description, created_at, updated_at \
                     FROM images ORDER BY name LIMIT $1 OFFSET $2",
                        &[&limit, &offset],
                    )
                    .await?;
                (total, rows)
            }
        };
        Ok(super::pagination::PaginatedResponse::new(
            rows.iter().map(map_image).collect(),
            total,
            page,
        ))
    }

    pub async fn count_images(&self) -> Result<i64> {
        let client = self.pool.get().await?;
        let row = client.query_one("SELECT COUNT(*) FROM images", &[]).await?;
        Ok(row.get(0))
    }

    /// Delete an image.
    pub async fn delete_image(&self, id: &str) -> Result<bool> {
        let client = self.pool.get().await?;
        let rows = client
            .execute("DELETE FROM images WHERE id = $1", &[&id])
            .await?;
        Ok(rows > 0)
    }

    /// Update image tags.
    pub async fn update_image_tags(&self, id: &str, tags: &str) -> Result<()> {
        let client = self.pool.get().await?;
        let now = chrono::Utc::now().to_rfc3339();
        client
            .execute(
                "UPDATE images SET tags = $1, updated_at = $2 WHERE id = $3",
                &[&tags, &now, &id],
            )
            .await?;
        Ok(())
    }
}
