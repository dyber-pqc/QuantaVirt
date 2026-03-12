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

fn default_version() -> String { "1.0".to_string() }
fn default_image_type() -> String { "template".to_string() }
fn default_format() -> String { "qcow2".to_string() }
fn default_tags() -> String { "[]".to_string() }

impl Database {
    /// Insert an image record.
    pub fn insert_image(&self, id: &str, img: &CreateImage) -> Result<Image> {
        {
            let conn = self.conn();
            conn.execute(
                "INSERT INTO images (id, name, version, image_type, format, size_bytes, \
                 checksum, tags, file_path, description) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                rusqlite::params![
                    id, img.name, img.version, img.image_type, img.format,
                    img.size_bytes, img.checksum, img.tags, img.file_path, img.description
                ],
            )?;
        }
        self.get_image(id)
    }

    /// Get an image by ID.
    pub fn get_image(&self, id: &str) -> Result<Image> {
        let conn = self.conn();
        let img = conn.query_row(
            "SELECT id, name, version, image_type, format, size_bytes, checksum, \
             tags, file_path, description, created_at, updated_at \
             FROM images WHERE id = ?1",
            [id],
            |row| {
                Ok(Image {
                    id: row.get(0)?,
                    name: row.get(1)?,
                    version: row.get(2)?,
                    image_type: row.get(3)?,
                    format: row.get(4)?,
                    size_bytes: row.get(5)?,
                    checksum: row.get(6)?,
                    tags: row.get(7)?,
                    file_path: row.get(8)?,
                    description: row.get(9)?,
                    created_at: row.get(10)?,
                    updated_at: row.get(11)?,
                })
            },
        )?;
        Ok(img)
    }

    /// List all images.
    pub fn list_images(&self, image_type: Option<&str>) -> Result<Vec<Image>> {
        let conn = self.conn();
        let (sql, params): (&str, Vec<Box<dyn rusqlite::types::ToSql>>) = match image_type {
            Some(t) => (
                "SELECT id, name, version, image_type, format, size_bytes, checksum, \
                 tags, file_path, description, created_at, updated_at \
                 FROM images WHERE image_type = ?1 ORDER BY name",
                vec![Box::new(t.to_string())],
            ),
            None => (
                "SELECT id, name, version, image_type, format, size_bytes, checksum, \
                 tags, file_path, description, created_at, updated_at \
                 FROM images ORDER BY name",
                vec![],
            ),
        };
        let mut stmt = conn.prepare(sql)?;
        let params_refs: Vec<&dyn rusqlite::types::ToSql> =
            params.iter().map(|p| p.as_ref()).collect();
        let images = stmt
            .query_map(params_refs.as_slice(), |row| {
                Ok(Image {
                    id: row.get(0)?,
                    name: row.get(1)?,
                    version: row.get(2)?,
                    image_type: row.get(3)?,
                    format: row.get(4)?,
                    size_bytes: row.get(5)?,
                    checksum: row.get(6)?,
                    tags: row.get(7)?,
                    file_path: row.get(8)?,
                    description: row.get(9)?,
                    created_at: row.get(10)?,
                    updated_at: row.get(11)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(images)
    }

    /// Delete an image.
    pub fn delete_image(&self, id: &str) -> Result<bool> {
        let conn = self.conn();
        let rows = conn.execute("DELETE FROM images WHERE id = ?1", [id])?;
        Ok(rows > 0)
    }

    /// Update image tags.
    pub fn update_image_tags(&self, id: &str, tags: &str) -> Result<()> {
        let conn = self.conn();
        let now = chrono::Utc::now().to_rfc3339();
        conn.execute(
            "UPDATE images SET tags = ?1, updated_at = ?2 WHERE id = ?3",
            rusqlite::params![tags, now, id],
        )?;
        Ok(())
    }
}
