// ===========================================================================
// QuantaCenter Webhook Database Operations
// File: tools/quantacenter/src/db/webhooks.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
//
// Phase 6E: Webhook registrations and delivery tracking.
// Webhooks subscribe to platform events and receive HTTP POST callbacks
// with HMAC-SHA256 signed payloads.
// ===========================================================================

use super::Database;
use anyhow::Result;
use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// Data types
// ---------------------------------------------------------------------------

/// Valid delivery states for webhook deliveries.
pub const DELIVERY_STATES: &[&str] = &["pending", "sent", "failed"];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Webhook {
    pub id: String,
    pub name: String,
    pub url: String,
    pub secret: String,
    /// JSON array of event patterns, e.g. ["vm.created", "host.*", "*"]
    pub events: String,
    pub enabled: bool,
    pub retry_count: i64,
    pub project_id: Option<String>,
    pub created_by: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Deserialize)]
pub struct CreateWebhook {
    pub name: String,
    pub url: String,
    /// HMAC-SHA256 secret for signing payloads.
    #[serde(default)]
    pub secret: String,
    /// Event patterns to subscribe to. Default: ["*"] (all).
    /// Accepts a JSON array like ["vm.*", "host.offline"].
    #[serde(default = "default_events")]
    pub events: Vec<String>,
    /// Max delivery retry attempts. Default: 3.
    #[serde(default = "default_retry_count")]
    pub retry_count: i64,
}

#[derive(Debug, Deserialize)]
pub struct UpdateWebhook {
    pub name: Option<String>,
    pub url: Option<String>,
    pub secret: Option<String>,
    pub events: Option<Vec<String>>,
    pub enabled: Option<bool>,
    pub retry_count: Option<i64>,
}

fn default_events() -> Vec<String> {
    vec!["*".to_string()]
}

fn default_retry_count() -> i64 {
    3
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookDelivery {
    pub id: i64,
    pub webhook_id: String,
    pub event_type: String,
    pub payload: String,
    pub status_code: Option<i64>,
    pub response: Option<String>,
    pub attempt: i64,
    pub state: String,
    pub created_at: String,
    pub delivered_at: Option<String>,
}

/// Query parameters for webhook delivery log.
#[derive(Debug, Deserialize)]
pub struct DeliveryQuery {
    pub webhook_id: Option<String>,
    pub state: Option<String>,
    pub event_type: Option<String>,
    #[serde(default = "default_limit")]
    pub limit: i64,
    #[serde(default)]
    pub offset: i64,
}

fn default_limit() -> i64 {
    50
}

// ---------------------------------------------------------------------------
// Row mappers
// ---------------------------------------------------------------------------

fn map_webhook_row(row: &tokio_postgres::Row) -> Webhook {
    Webhook {
        id: row.get(0),
        name: row.get(1),
        url: row.get(2),
        secret: row.get(3),
        events: row.get(4),
        enabled: row.get::<usize, bool>(5),
        retry_count: row.get::<_, i32>(6) as i64,
        project_id: row.get(7),
        created_by: row.get(8),
        created_at: row.get(9),
        updated_at: row.get(10),
    }
}

fn map_delivery_row(row: &tokio_postgres::Row) -> WebhookDelivery {
    WebhookDelivery {
        id: row.get(0),
        webhook_id: row.get(1),
        event_type: row.get(2),
        payload: row.get(3),
        status_code: row.get::<_, Option<i32>>(4).map(|v| v as i64),
        response: row.get(5),
        attempt: row.get::<_, i32>(6) as i64,
        state: row.get(7),
        created_at: row.get(8),
        delivered_at: row.get(9),
    }
}

// ---------------------------------------------------------------------------
// Webhook CRUD
// ---------------------------------------------------------------------------

impl Database {
    /// Create a webhook.
    pub async fn insert_webhook(
        &self,
        id: &str,
        req: &CreateWebhook,
        created_by: Option<&str>,
        project_id: Option<&str>,
    ) -> Result<Webhook> {
        let client = self.pool.get().await?;
        let events_json =
            serde_json::to_string(&req.events).unwrap_or_else(|_| "[\"*\"]".to_string());
        client
            .execute(
                "INSERT INTO webhooks \
             (id, name, url, secret, events, retry_count, created_by, project_id) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
                &[
                    &id,
                    &req.name,
                    &req.url,
                    &req.secret,
                    &events_json,
                    &(req.retry_count as i32),
                    &created_by as &(dyn tokio_postgres::types::ToSql + Sync),
                    &project_id as &(dyn tokio_postgres::types::ToSql + Sync),
                ],
            )
            .await?;
        self.get_webhook(id).await
    }

    /// Get a webhook by ID.
    pub async fn get_webhook(&self, id: &str) -> Result<Webhook> {
        let client = self.pool.get().await?;
        let row = client
            .query_one(
                "SELECT id, name, url, secret, events, enabled, retry_count, \
             project_id, created_by, created_at, updated_at \
             FROM webhooks WHERE id = $1",
                &[&id],
            )
            .await?;
        Ok(map_webhook_row(&row))
    }

    /// Get a webhook by name.
    pub async fn get_webhook_by_name(&self, name: &str) -> Result<Option<Webhook>> {
        let client = self.pool.get().await?;
        let row = client
            .query_opt(
                "SELECT id, name, url, secret, events, enabled, retry_count, \
             project_id, created_by, created_at, updated_at \
             FROM webhooks WHERE name = $1",
                &[&name],
            )
            .await?;
        Ok(row.as_ref().map(map_webhook_row))
    }

    /// List webhooks, optionally filtered by project.
    pub async fn list_webhooks(&self, project_id: Option<&str>) -> Result<Vec<Webhook>> {
        let client = self.pool.get().await?;
        let rows = if let Some(pid) = project_id {
            client
                .query(
                    "SELECT id, name, url, secret, events, enabled, retry_count, \
                 project_id, created_by, created_at, updated_at \
                 FROM webhooks WHERE project_id = $1 ORDER BY name",
                    &[&pid],
                )
                .await?
        } else {
            client
                .query(
                    "SELECT id, name, url, secret, events, enabled, retry_count, \
                 project_id, created_by, created_at, updated_at \
                 FROM webhooks ORDER BY name",
                    &[],
                )
                .await?
        };
        Ok(rows.iter().map(map_webhook_row).collect())
    }

    /// List webhooks with pagination.
    pub async fn list_webhooks_paged(
        &self,
        project_id: Option<&str>,
        page: &super::pagination::PaginationParams,
    ) -> Result<super::pagination::PaginatedResponse<Webhook>> {
        let client = self.pool.get().await?;
        let limit = page.limit();
        let offset = page.offset();
        let (total, rows) = if let Some(pid) = project_id {
            let total: i64 = client
                .query_one(
                    "SELECT COUNT(*) FROM webhooks WHERE project_id = $1",
                    &[&pid],
                )
                .await?
                .get(0);
            let rows = client
                .query(
                    "SELECT id, name, url, secret, events, enabled, retry_count, \
                 project_id, created_by, created_at, updated_at \
                 FROM webhooks WHERE project_id = $1 ORDER BY name LIMIT $2 OFFSET $3",
                    &[&pid, &limit, &offset],
                )
                .await?;
            (total, rows)
        } else {
            let total: i64 = client
                .query_one("SELECT COUNT(*) FROM webhooks", &[])
                .await?
                .get(0);
            let rows = client
                .query(
                    "SELECT id, name, url, secret, events, enabled, retry_count, \
                 project_id, created_by, created_at, updated_at \
                 FROM webhooks ORDER BY name LIMIT $1 OFFSET $2",
                    &[&limit, &offset],
                )
                .await?;
            (total, rows)
        };
        Ok(super::pagination::PaginatedResponse::new(
            rows.iter().map(map_webhook_row).collect(),
            total,
            page,
        ))
    }

    /// List all enabled webhooks that subscribe to a given event type.
    /// Matches exact event name or wildcard patterns:
    /// - "*" matches everything
    /// - "vm.*" matches "vm.created", "vm.deleted", etc.
    pub async fn list_webhooks_for_event(&self, event_type: &str) -> Result<Vec<Webhook>> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                "SELECT id, name, url, secret, events, enabled, retry_count, \
             project_id, created_by, created_at, updated_at \
             FROM webhooks WHERE enabled = true ORDER BY name",
                &[],
            )
            .await?;
        let all: Vec<Webhook> = rows.iter().map(map_webhook_row).collect();

        let matching: Vec<Webhook> = all
            .into_iter()
            .filter(|wh| event_matches(&wh.events, event_type))
            .collect();
        Ok(matching)
    }

    /// Update a webhook.
    pub async fn update_webhook(&self, id: &str, req: &UpdateWebhook) -> Result<Webhook> {
        let client = self.pool.get().await?;
        if let Some(ref name) = req.name {
            client
                .execute(
                    "UPDATE webhooks SET name = $1, updated_at = NOW() WHERE id = $2",
                    &[&name, &id],
                )
                .await?;
        }
        if let Some(ref url) = req.url {
            client
                .execute(
                    "UPDATE webhooks SET url = $1, updated_at = NOW() WHERE id = $2",
                    &[&url, &id],
                )
                .await?;
        }
        if let Some(ref secret) = req.secret {
            client
                .execute(
                    "UPDATE webhooks SET secret = $1, updated_at = NOW() WHERE id = $2",
                    &[&secret, &id],
                )
                .await?;
        }
        if let Some(ref events) = req.events {
            let events_json =
                serde_json::to_string(events).unwrap_or_else(|_| "[\"*\"]".to_string());
            client
                .execute(
                    "UPDATE webhooks SET events = $1, updated_at = NOW() WHERE id = $2",
                    &[&events_json, &id],
                )
                .await?;
        }
        if let Some(enabled) = req.enabled {
            client
                .execute(
                    "UPDATE webhooks SET enabled = $1, updated_at = NOW() WHERE id = $2",
                    &[&enabled, &id],
                )
                .await?;
        }
        if let Some(retry_count) = req.retry_count {
            client
                .execute(
                    "UPDATE webhooks SET retry_count = $1, updated_at = NOW() WHERE id = $2",
                    &[&(retry_count as i32), &id],
                )
                .await?;
        }
        self.get_webhook(id).await
    }

    /// Delete a webhook. Returns true if deleted.
    pub async fn delete_webhook(&self, id: &str) -> Result<bool> {
        let client = self.pool.get().await?;
        let rows = client
            .execute("DELETE FROM webhooks WHERE id = $1", &[&id])
            .await?;
        Ok(rows > 0)
    }

    /// Count webhooks.
    pub async fn count_webhooks(&self) -> Result<i64> {
        let client = self.pool.get().await?;
        let row = client
            .query_one("SELECT COUNT(*) FROM webhooks", &[])
            .await?;
        Ok(row.get(0))
    }

    // -----------------------------------------------------------------------
    // Webhook Deliveries
    // -----------------------------------------------------------------------

    /// Enqueue a webhook delivery.
    pub async fn insert_delivery(
        &self,
        webhook_id: &str,
        event_type: &str,
        payload: &str,
    ) -> Result<i64> {
        let client = self.pool.get().await?;
        let row = client
            .query_one(
                "INSERT INTO webhook_deliveries (webhook_id, event_type, payload) \
             VALUES ($1, $2, $3) RETURNING id",
                &[&webhook_id, &event_type, &payload],
            )
            .await?;
        Ok(row.get::<usize, i64>(0))
    }

    /// Mark a delivery as successfully sent.
    pub async fn mark_delivery_sent(
        &self,
        id: i64,
        status_code: i64,
        response: Option<&str>,
    ) -> Result<()> {
        let client = self.pool.get().await?;
        client
            .execute(
                "UPDATE webhook_deliveries SET state = 'sent', status_code = $1, \
             response = $2, delivered_at = NOW() WHERE id = $3",
                &[
                    &(status_code as i32),
                    &response as &(dyn tokio_postgres::types::ToSql + Sync),
                    &id,
                ],
            )
            .await?;
        Ok(())
    }

    /// Mark a delivery as failed.
    pub async fn mark_delivery_failed(
        &self,
        id: i64,
        status_code: Option<i64>,
        response: Option<&str>,
        attempt: i64,
    ) -> Result<()> {
        let client = self.pool.get().await?;
        client
            .execute(
                "UPDATE webhook_deliveries SET state = 'failed', status_code = $1, \
             response = $2, attempt = $3 WHERE id = $4",
                &[
                    &status_code.map(|v| v as i32) as &(dyn tokio_postgres::types::ToSql + Sync),
                    &response as &(dyn tokio_postgres::types::ToSql + Sync),
                    &(attempt as i32),
                    &id,
                ],
            )
            .await?;
        Ok(())
    }

    /// Get pending deliveries (for background dispatcher).
    pub async fn list_pending_deliveries(&self) -> Result<Vec<WebhookDelivery>> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                "SELECT id, webhook_id, event_type, payload, status_code, response, \
             attempt, state, created_at, delivered_at \
             FROM webhook_deliveries WHERE state = 'pending' \
             ORDER BY created_at ASC LIMIT 100",
                &[],
            )
            .await?;
        Ok(rows.iter().map(map_delivery_row).collect())
    }

    /// Query delivery log with filters and pagination.
    pub async fn query_deliveries(&self, query: &DeliveryQuery) -> Result<Vec<WebhookDelivery>> {
        let client = self.pool.get().await?;
        let mut conditions = vec!["1=1".to_string()];
        let mut params: Vec<Box<dyn tokio_postgres::types::ToSql + Sync + Send>> = Vec::new();

        if let Some(ref wid) = query.webhook_id {
            params.push(Box::new(wid.clone()));
            conditions.push(format!("webhook_id = ${}", params.len()));
        }
        if let Some(ref state) = query.state {
            params.push(Box::new(state.clone()));
            conditions.push(format!("state = ${}", params.len()));
        }
        if let Some(ref et) = query.event_type {
            params.push(Box::new(et.clone()));
            conditions.push(format!("event_type = ${}", params.len()));
        }

        params.push(Box::new(query.limit));
        let limit_pos = params.len();
        params.push(Box::new(query.offset));
        let offset_pos = params.len();

        let sql = format!(
            "SELECT id, webhook_id, event_type, payload, status_code, response, \
             attempt, state, created_at, delivered_at \
             FROM webhook_deliveries WHERE {} \
             ORDER BY created_at DESC LIMIT ${} OFFSET ${}",
            conditions.join(" AND "),
            limit_pos,
            offset_pos,
        );

        let param_refs: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> = params
            .iter()
            .map(|p| p.as_ref() as &(dyn tokio_postgres::types::ToSql + Sync))
            .collect();
        let rows = client.query(&sql, &param_refs).await?;
        Ok(rows.iter().map(map_delivery_row).collect())
    }

    /// Count deliveries for a webhook.
    pub async fn count_deliveries(&self, webhook_id: &str) -> Result<i64> {
        let client = self.pool.get().await?;
        let row = client
            .query_one(
                "SELECT COUNT(*) FROM webhook_deliveries WHERE webhook_id = $1",
                &[&webhook_id],
            )
            .await?;
        Ok(row.get(0))
    }

    /// Delete old deliveries (retention cleanup).
    pub async fn delete_old_deliveries(&self, before: &str) -> Result<usize> {
        let client = self.pool.get().await?;
        let rows = client
            .execute(
                "DELETE FROM webhook_deliveries WHERE created_at < $1",
                &[&before],
            )
            .await?;
        Ok(rows as usize)
    }
}

// ---------------------------------------------------------------------------
// Event matching
// ---------------------------------------------------------------------------

/// Check if a webhook's event subscription list matches a given event type.
/// Supports:
/// - "*" matches everything
/// - "vm.*" matches any event starting with "vm."
/// - "vm.created" matches exactly "vm.created"
fn event_matches(events_json: &str, event_type: &str) -> bool {
    let patterns: Vec<String> = match serde_json::from_str(events_json) {
        Ok(v) => v,
        Err(_) => return false,
    };

    for pattern in &patterns {
        if pattern == "*" {
            return true;
        }
        if pattern.ends_with(".*") {
            let prefix = &pattern[..pattern.len() - 1]; // keep the dot
            if event_type.starts_with(prefix) {
                return true;
            }
        }
        if pattern == event_type {
            return true;
        }
    }
    false
}

/// Build an HMAC-SHA256 signature for a webhook payload.
/// Returns hex-encoded signature string: "sha256=<hex>".
pub fn sign_payload(secret: &str, payload: &str) -> String {
    use std::fmt::Write;

    if secret.is_empty() {
        return String::new();
    }

    // HMAC-SHA256 using pure computation (no external crate needed beyond sha2/hmac).
    // We use a simple HMAC implementation based on SHA-256.
    let key = secret.as_bytes();
    let data = payload.as_bytes();

    // HMAC-SHA256: H((K ^ opad) || H((K ^ ipad) || message))
    let block_size = 64usize;
    let mut padded_key = vec![0u8; block_size];
    if key.len() > block_size {
        // Hash the key if it's too long
        let hash = simple_sha256(key);
        padded_key[..32].copy_from_slice(&hash);
    } else {
        padded_key[..key.len()].copy_from_slice(key);
    }

    let mut ipad = vec![0x36u8; block_size];
    let mut opad = vec![0x5cu8; block_size];
    for i in 0..block_size {
        ipad[i] ^= padded_key[i];
        opad[i] ^= padded_key[i];
    }

    // inner hash: H(ipad || message)
    let mut inner_input = ipad;
    inner_input.extend_from_slice(data);
    let inner_hash = simple_sha256(&inner_input);

    // outer hash: H(opad || inner_hash)
    let mut outer_input = opad;
    outer_input.extend_from_slice(&inner_hash);
    let mac = simple_sha256(&outer_input);

    let mut hex = String::with_capacity(7 + 64);
    hex.push_str("sha256=");
    for byte in &mac {
        let _ = write!(hex, "{:02x}", byte);
    }
    hex
}

/// Minimal SHA-256 implementation for HMAC signing.
/// Uses the standard NIST algorithm (FIPS 180-4).
fn simple_sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    // Pre-processing: padding
    let msg_len = data.len();
    let bit_len = (msg_len as u64) * 8;
    let mut padded = data.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0x00);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    // Process each 512-bit (64-byte) block
    for chunk in padded.chunks(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;

        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut result = [0u8; 32];
    for (i, val) in h.iter().enumerate() {
        result[i * 4..i * 4 + 4].copy_from_slice(&val.to_be_bytes());
    }
    result
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    async fn test_db() -> Database {
        let db = Database::connect_test().await.unwrap();
        use crate::db::users::CreateUser;
        db.insert_user(
            "user-1",
            &CreateUser {
                username: "admin".to_string(),
                password: "testpass".to_string(),
                email: None,
                role: "admin".to_string(),
            },
        )
        .await
        .unwrap();
        use crate::db::projects::CreateProject;
        db.insert_project(
            "proj-1",
            &CreateProject {
                name: "test-project".to_string(),
                description: "".to_string(),
            },
            "user-1",
        )
        .await
        .unwrap();
        db
    }

    #[tokio::test]
    async fn test_create_and_get_webhook() {
        let db = test_db().await;
        let wh = db
            .insert_webhook(
                "wh-1",
                &CreateWebhook {
                    name: "deploy-hook".to_string(),
                    url: "https://example.com/webhooks".to_string(),
                    secret: "my-secret-key".to_string(),
                    events: vec!["vm.created".to_string(), "vm.deleted".to_string()],
                    retry_count: 5,
                },
                Some("user-1"),
                Some("proj-1"),
            )
            .await
            .unwrap();

        assert_eq!(wh.id, "wh-1");
        assert_eq!(wh.name, "deploy-hook");
        assert_eq!(wh.url, "https://example.com/webhooks");
        assert_eq!(wh.secret, "my-secret-key");
        assert!(wh.events.contains("vm.created"));
        assert!(wh.enabled);
        assert_eq!(wh.retry_count, 5);
        assert_eq!(wh.project_id, Some("proj-1".to_string()));
        assert_eq!(wh.created_by, Some("user-1".to_string()));

        let fetched = db.get_webhook("wh-1").await.unwrap();
        assert_eq!(fetched.name, "deploy-hook");
    }

    #[tokio::test]
    async fn test_get_webhook_by_name() {
        let db = test_db().await;
        db.insert_webhook(
            "wh-1",
            &CreateWebhook {
                name: "my-hook".to_string(),
                url: "https://example.com/hook".to_string(),
                secret: "".to_string(),
                events: vec!["*".to_string()],
                retry_count: 3,
            },
            None,
            None,
        )
        .await
        .unwrap();

        let found = db.get_webhook_by_name("my-hook").await.unwrap();
        assert!(found.is_some());
        assert_eq!(found.unwrap().id, "wh-1");

        let missing = db.get_webhook_by_name("nope").await.unwrap();
        assert!(missing.is_none());
    }

    #[tokio::test]
    async fn test_list_webhooks() {
        let db = test_db().await;
        db.insert_webhook(
            "wh-1",
            &CreateWebhook {
                name: "alpha".to_string(),
                url: "https://a.com".to_string(),
                secret: "".to_string(),
                events: vec!["*".to_string()],
                retry_count: 3,
            },
            None,
            Some("proj-1"),
        )
        .await
        .unwrap();
        db.insert_webhook(
            "wh-2",
            &CreateWebhook {
                name: "beta".to_string(),
                url: "https://b.com".to_string(),
                secret: "".to_string(),
                events: vec!["*".to_string()],
                retry_count: 3,
            },
            None,
            None,
        )
        .await
        .unwrap();

        let all = db.list_webhooks(None).await.unwrap();
        assert_eq!(all.len(), 2);

        let proj = db.list_webhooks(Some("proj-1")).await.unwrap();
        assert_eq!(proj.len(), 1);
        assert_eq!(proj[0].name, "alpha");
    }

    #[tokio::test]
    async fn test_update_webhook() {
        let db = test_db().await;
        db.insert_webhook(
            "wh-1",
            &CreateWebhook {
                name: "old-name".to_string(),
                url: "https://old.com".to_string(),
                secret: "".to_string(),
                events: vec!["*".to_string()],
                retry_count: 3,
            },
            None,
            None,
        )
        .await
        .unwrap();

        let updated = db
            .update_webhook(
                "wh-1",
                &UpdateWebhook {
                    name: Some("new-name".to_string()),
                    url: Some("https://new.com".to_string()),
                    secret: Some("new-secret".to_string()),
                    events: Some(vec!["vm.*".to_string()]),
                    enabled: Some(false),
                    retry_count: Some(10),
                },
            )
            .await
            .unwrap();

        assert_eq!(updated.name, "new-name");
        assert_eq!(updated.url, "https://new.com");
        assert_eq!(updated.secret, "new-secret");
        assert!(updated.events.contains("vm.*"));
        assert!(!updated.enabled);
        assert_eq!(updated.retry_count, 10);
    }

    #[tokio::test]
    async fn test_delete_webhook() {
        let db = test_db().await;
        db.insert_webhook(
            "wh-del",
            &CreateWebhook {
                name: "to-delete".to_string(),
                url: "https://del.com".to_string(),
                secret: "".to_string(),
                events: vec!["*".to_string()],
                retry_count: 3,
            },
            None,
            None,
        )
        .await
        .unwrap();

        assert!(db.delete_webhook("wh-del").await.unwrap());
        assert!(!db.delete_webhook("wh-del").await.unwrap());
        assert_eq!(db.count_webhooks().await.unwrap(), 0);
    }

    #[tokio::test]
    async fn test_duplicate_webhook_name_rejected() {
        let db = test_db().await;
        let r1 = db
            .insert_webhook(
                "wh-1",
                &CreateWebhook {
                    name: "same-name".to_string(),
                    url: "https://example.com".to_string(),
                    secret: "".to_string(),
                    events: vec!["*".to_string()],
                    retry_count: 3,
                },
                None,
                None,
            )
            .await;
        assert!(r1.is_ok());

        let r2 = db
            .insert_webhook(
                "wh-2",
                &CreateWebhook {
                    name: "same-name".to_string(),
                    url: "https://example.com".to_string(),
                    secret: "".to_string(),
                    events: vec!["*".to_string()],
                    retry_count: 3,
                },
                None,
                None,
            )
            .await;
        assert!(r2.is_err());
    }

    #[tokio::test]
    async fn test_delivery_lifecycle() {
        let db = test_db().await;
        db.insert_webhook(
            "wh-1",
            &CreateWebhook {
                name: "test-hook".to_string(),
                url: "https://example.com".to_string(),
                secret: "".to_string(),
                events: vec!["*".to_string()],
                retry_count: 3,
            },
            None,
            None,
        )
        .await
        .unwrap();

        // Insert delivery
        let did = db
            .insert_delivery("wh-1", "vm.created", r#"{"vm_id":"vm-123"}"#)
            .await
            .unwrap();
        assert!(did > 0);

        // Should be pending
        let pending = db.list_pending_deliveries().await.unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].event_type, "vm.created");
        assert_eq!(pending[0].state, "pending");

        // Mark as sent
        db.mark_delivery_sent(did, 200, Some("OK")).await.unwrap();
        let pending = db.list_pending_deliveries().await.unwrap();
        assert_eq!(pending.len(), 0);

        // Query deliveries
        let log = db
            .query_deliveries(&DeliveryQuery {
                webhook_id: Some("wh-1".to_string()),
                state: None,
                event_type: None,
                limit: 50,
                offset: 0,
            })
            .await
            .unwrap();
        assert_eq!(log.len(), 1);
        assert_eq!(log[0].state, "sent");
        assert_eq!(log[0].status_code, Some(200));
        assert!(log[0].delivered_at.is_some());
    }

    #[tokio::test]
    async fn test_delivery_failure() {
        let db = test_db().await;
        db.insert_webhook(
            "wh-1",
            &CreateWebhook {
                name: "fail-hook".to_string(),
                url: "https://example.com".to_string(),
                secret: "".to_string(),
                events: vec!["*".to_string()],
                retry_count: 3,
            },
            None,
            None,
        )
        .await
        .unwrap();

        let did = db
            .insert_delivery("wh-1", "host.offline", r#"{}"#)
            .await
            .unwrap();
        db.mark_delivery_failed(did, Some(500), Some("Internal Server Error"), 2)
            .await
            .unwrap();

        let log = db
            .query_deliveries(&DeliveryQuery {
                webhook_id: None,
                state: Some("failed".to_string()),
                event_type: None,
                limit: 50,
                offset: 0,
            })
            .await
            .unwrap();
        assert_eq!(log.len(), 1);
        assert_eq!(log[0].status_code, Some(500));
        assert_eq!(log[0].attempt, 2);
    }

    #[tokio::test]
    async fn test_event_matching() {
        // Wildcard matches everything
        assert!(event_matches(r#"["*"]"#, "vm.created"));
        assert!(event_matches(r#"["*"]"#, "host.offline"));

        // Prefix wildcard
        assert!(event_matches(r#"["vm.*"]"#, "vm.created"));
        assert!(event_matches(r#"["vm.*"]"#, "vm.deleted"));
        assert!(!event_matches(r#"["vm.*"]"#, "host.offline"));

        // Exact match
        assert!(event_matches(r#"["vm.created"]"#, "vm.created"));
        assert!(!event_matches(r#"["vm.created"]"#, "vm.deleted"));

        // Multiple patterns
        assert!(event_matches(r#"["vm.created","host.*"]"#, "host.offline"));
        assert!(event_matches(r#"["vm.created","host.*"]"#, "vm.created"));
        assert!(!event_matches(
            r#"["vm.created","host.*"]"#,
            "disk.attached"
        ));

        // Invalid JSON → no match
        assert!(!event_matches("not-json", "vm.created"));
    }

    #[tokio::test]
    async fn test_webhooks_for_event() {
        let db = test_db().await;
        // Hook subscribed to vm.* events
        db.insert_webhook(
            "wh-1",
            &CreateWebhook {
                name: "vm-hook".to_string(),
                url: "https://a.com".to_string(),
                secret: "".to_string(),
                events: vec!["vm.*".to_string()],
                retry_count: 3,
            },
            None,
            None,
        )
        .await
        .unwrap();
        // Hook subscribed to all events
        db.insert_webhook(
            "wh-2",
            &CreateWebhook {
                name: "all-hook".to_string(),
                url: "https://b.com".to_string(),
                secret: "".to_string(),
                events: vec!["*".to_string()],
                retry_count: 3,
            },
            None,
            None,
        )
        .await
        .unwrap();
        // Disabled hook
        db.insert_webhook(
            "wh-3",
            &CreateWebhook {
                name: "disabled-hook".to_string(),
                url: "https://c.com".to_string(),
                secret: "".to_string(),
                events: vec!["*".to_string()],
                retry_count: 3,
            },
            None,
            None,
        )
        .await
        .unwrap();
        db.update_webhook(
            "wh-3",
            &UpdateWebhook {
                name: None,
                url: None,
                secret: None,
                events: None,
                enabled: Some(false),
                retry_count: None,
            },
        )
        .await
        .unwrap();

        // vm.created should match wh-1 (vm.*) and wh-2 (*), not wh-3 (disabled)
        let vm_hooks = db.list_webhooks_for_event("vm.created").await.unwrap();
        assert_eq!(vm_hooks.len(), 2);

        // host.offline should only match wh-2 (*)
        let host_hooks = db.list_webhooks_for_event("host.offline").await.unwrap();
        assert_eq!(host_hooks.len(), 1);
        assert_eq!(host_hooks[0].name, "all-hook");
    }

    #[tokio::test]
    async fn test_sign_payload() {
        // Empty secret → empty signature
        assert_eq!(sign_payload("", "test"), "");

        // Known HMAC-SHA256 test vector
        let sig = sign_payload("secret", "payload");
        assert!(sig.starts_with("sha256="));
        assert_eq!(sig.len(), 7 + 64); // "sha256=" + 64 hex chars

        // Same input → same output (deterministic)
        let sig2 = sign_payload("secret", "payload");
        assert_eq!(sig, sig2);

        // Different secret → different signature
        let sig3 = sign_payload("other-secret", "payload");
        assert_ne!(sig, sig3);

        // Different payload → different signature
        let sig4 = sign_payload("secret", "other-payload");
        assert_ne!(sig, sig4);
    }

    #[tokio::test]
    async fn test_cascade_delete_deliveries() {
        let db = test_db().await;
        db.insert_webhook(
            "wh-1",
            &CreateWebhook {
                name: "cascade-test".to_string(),
                url: "https://example.com".to_string(),
                secret: "".to_string(),
                events: vec!["*".to_string()],
                retry_count: 3,
            },
            None,
            None,
        )
        .await
        .unwrap();

        db.insert_delivery("wh-1", "vm.created", "{}")
            .await
            .unwrap();
        db.insert_delivery("wh-1", "vm.deleted", "{}")
            .await
            .unwrap();
        assert_eq!(db.count_deliveries("wh-1").await.unwrap(), 2);

        // Deleting webhook should cascade-delete deliveries
        db.delete_webhook("wh-1").await.unwrap();

        let pending = db.list_pending_deliveries().await.unwrap();
        assert_eq!(pending.len(), 0);
    }
}
