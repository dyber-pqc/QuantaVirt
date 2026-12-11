// ===========================================================================
// QuantaCenter Audit API & Recording Middleware
// File: tools/quantacenter/src/api/audit.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
//
// Phase 4C: Automatic audit trail for every mutating API request.
// The recording middleware captures who/what/when/where for POST/PUT/DELETE
// and writes to the audit_log table. Query endpoints let admins review
// and export the audit trail.
// ===========================================================================

use super::AppState;
use crate::api::auth::{require_role, Claims};
use crate::db::audit::{AuditInsert, AuditQuery};
use axum::{
    extract::{Query, Request, State},
    http::{Method, StatusCode},
    middleware::Next,
    response::Response,
    routing::get,
    Extension, Json, Router,
};
use std::sync::Arc;

// ---------------------------------------------------------------------------
// Routes (admin only — read audit log)
// ---------------------------------------------------------------------------

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/", get(query_audit))
        .route("/export", get(export_audit))
        .route("/stats", get(audit_stats))
        .route("/verify", get(verify_audit_chain))
}

// ---------------------------------------------------------------------------
// Audit Recording Middleware
// ---------------------------------------------------------------------------

/// Middleware that records an audit entry for every mutating request.
/// Runs AFTER the handler (captures response status code).
/// Only logs POST, PUT, DELETE, PATCH — skips GET/HEAD/OPTIONS.
pub async fn audit_middleware(
    State(state): State<Arc<AppState>>,
    request: Request,
    next: Next,
) -> Response {
    let method = request.method().clone();

    // Skip read-only methods
    if matches!(method, Method::GET | Method::HEAD | Method::OPTIONS) {
        return next.run(request).await;
    }

    // Capture request metadata before handler runs
    let path = request.uri().path().to_string();
    let claims = request.extensions().get::<Claims>().cloned();
    let source_ip = request
        .headers()
        .get("x-forwarded-for")
        .or_else(|| request.headers().get("x-real-ip"))
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let user_agent = request
        .headers()
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    // Determine resource_type and action from path + method
    let (resource_type, resource_id) = parse_resource_from_path(&path);
    let action = method_to_action(&method, &path);

    // Run the handler
    let response = next.run(request).await;
    let status_code = response.status().as_u16() as i64;

    // Record audit entry (fire-and-forget, don't block response)
    let _ = state
        .db
        .insert_audit(&AuditInsert {
            user_id: claims.as_ref().map(|c| c.sub.as_str()),
            username: claims.as_ref().map(|c| c.username.as_str()),
            action: &action,
            resource_type: &resource_type,
            resource_id: resource_id.as_deref(),
            source_ip: source_ip.as_deref(),
            user_agent: user_agent.as_deref(),
            request_method: Some(method.as_str()),
            request_path: Some(&path),
            status_code: Some(status_code),
            old_value: None, // Would require cloning response body — skipped for performance
            new_value: None,
        })
        .await;

    response
}

/// Extract resource_type and optional resource_id from the API path.
/// e.g. "/api/v1/vms/abc-123" → ("vm", Some("abc-123"))
///      "/api/v1/hosts/heartbeat" → ("host", None)
fn parse_resource_from_path(path: &str) -> (String, Option<String>) {
    let segments: Vec<&str> = path
        .trim_start_matches("/api/v1/")
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();

    if segments.is_empty() {
        return ("unknown".to_string(), None);
    }

    // Singularize the resource name
    let resource_type = singularize(segments[0]);

    // If there's a second segment and it looks like an ID (UUID-ish), capture it.
    // Known action/sub-resource names are NOT IDs.
    const KNOWN_ACTIONS: &[&str] = &[
        "heartbeat",
        "start",
        "stop",
        "shutdown",
        "freeze",
        "thaw",
        "attach",
        "detach",
        "failover",
        "failback",
        "exec",
        "login",
        "logout",
        "refresh",
        "password",
        "api-keys",
        "export",
        "stats",
        "test",
        "revert",
        "clone",
        "deploy",
        "evaluate",
        "scan",
        "status",
        "health",
        "events",
        "config",
        "members",
        "quotas",
        "permissions",
        "recalculate",
        "deliveries",
        "versions",
        "rotate",
        "sync",
        "test",
        "mappings",
        "groups",
        "authorize",
        "callback",
        "device",
        "poll",
        "complete",
        "violations",
        "scans",
    ];
    let resource_id = segments.get(1).and_then(|s| {
        if KNOWN_ACTIONS.contains(s) {
            None
        } else if s.contains('-') || s.len() > 8 {
            Some(s.to_string())
        } else {
            None
        }
    });

    (resource_type, resource_id)
}

/// Singularize common resource names.
fn singularize(plural: &str) -> String {
    match plural {
        "vms" => "vm".to_string(),
        "hosts" => "host".to_string(),
        "users" => "user".to_string(),
        "disks" | "storage" => "disk".to_string(),
        "networks" => "network".to_string(),
        "migrations" => "migration".to_string(),
        "images" => "image".to_string(),
        "stacks" => "stack".to_string(),
        "metrics" => "metric".to_string(),
        "alerts" => "alert".to_string(),
        "san" => "san".to_string(),
        "sdn" => "sdn".to_string(),
        "guest" => "guest".to_string(),
        "auth" => "auth".to_string(),
        "ha" => "ha".to_string(),
        "drs" => "drs".to_string(),
        "dr" => "dr".to_string(),
        "crypto" => "crypto".to_string(),
        "projects" => "project".to_string(),
        "quotas" => "quota".to_string(),
        "snapshots" => "snapshot".to_string(),
        "templates" => "template".to_string(),
        "notifications" => "notification".to_string(),
        "channels" => "notification_channel".to_string(),
        "webhooks" => "webhook".to_string(),
        "secrets" => "secret".to_string(),
        "api-keys" => "api_key".to_string(),
        "auth-providers" => "auth_provider".to_string(),
        "policies" => "policy".to_string(),
        "scans" => "compliance_scan".to_string(),
        other => other.to_string(),
    }
}

/// Derive action name from HTTP method + path context.
fn method_to_action(method: &Method, path: &str) -> String {
    let path_lower = path.to_lowercase();

    // Special action names for known patterns
    if path_lower.contains("/login") {
        return "login".to_string();
    }
    if path_lower.contains("/logout") {
        return "logout".to_string();
    }
    if path_lower.contains("/start") {
        return "start".to_string();
    }
    if path_lower.contains("/stop") {
        return "stop".to_string();
    }
    if path_lower.contains("/attach") {
        return "attach".to_string();
    }
    if path_lower.contains("/detach") {
        return "detach".to_string();
    }
    if path_lower.contains("/failover") {
        return "failover".to_string();
    }
    if path_lower.contains("/failback") {
        return "failback".to_string();
    }
    if path_lower.contains("/freeze") {
        return "freeze".to_string();
    }
    if path_lower.contains("/thaw") {
        return "thaw".to_string();
    }
    if path_lower.contains("/shutdown") {
        return "shutdown".to_string();
    }
    if path_lower.contains("/exec") {
        return "exec".to_string();
    }
    if path_lower.contains("/heartbeat") {
        return "heartbeat".to_string();
    }
    if path_lower.contains("/password") {
        return "change_password".to_string();
    }
    if path_lower.contains("/refresh") {
        return "refresh_token".to_string();
    }
    if path_lower.contains("/revert") {
        return "revert".to_string();
    }
    if path_lower.contains("/recalculate") {
        return "recalculate".to_string();
    }
    if path_lower.contains("/clone") {
        return "clone".to_string();
    }
    if path_lower.contains("/deploy") {
        return "deploy".to_string();
    }
    if path_lower.contains("/rotate") {
        return "rotate".to_string();
    }

    // Generic action from HTTP method
    match *method {
        Method::POST => "create".to_string(),
        Method::PUT | Method::PATCH => "update".to_string(),
        Method::DELETE => "delete".to_string(),
        _ => "unknown".to_string(),
    }
}

// ---------------------------------------------------------------------------
// Query endpoints
// ---------------------------------------------------------------------------

type ApiError = (StatusCode, Json<serde_json::Value>);

fn err(status: StatusCode, msg: &str) -> ApiError {
    (status, Json(serde_json::json!({"error": msg})))
}

/// GET /api/v1/audit — query audit log with filters and pagination.
async fn query_audit(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Query(q): Query<AuditQuery>,
) -> Result<Json<crate::db::audit::AuditPage>, ApiError> {
    require_role(&claims, "admin")?;

    let page = state.db.query_audit(&q).await.map_err(|e| {
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("DB error: {}", e),
        )
    })?;
    Ok(Json(page))
}

/// GET /api/v1/audit/export — export audit log as JSON array (no pagination).
async fn export_audit(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Query(q): Query<AuditQuery>,
) -> Result<Json<Vec<crate::db::audit::AuditEntry>>, ApiError> {
    require_role(&claims, "admin")?;

    let entries = state.db.export_audit(&q).await.map_err(|e| {
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("DB error: {}", e),
        )
    })?;
    Ok(Json(entries))
}

/// GET /api/v1/audit/stats — audit log statistics.
async fn audit_stats(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&claims, "admin")?;

    let total = state.db.count_audit_entries().await.map_err(|e| {
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("DB error: {}", e),
        )
    })?;

    Ok(Json(serde_json::json!({
        "total_entries": total,
    })))
}

/// GET /api/v1/audit/verify — check the audit log's hash chain (admin).
async fn verify_audit_chain(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
) -> Result<Json<crate::db::audit::AuditChainReport>, ApiError> {
    require_role(&claims, "admin")?;
    let report = state.db.verify_audit_chain().await.map_err(|e| {
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("DB error: {}", e),
        )
    })?;
    Ok(Json(report))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_resource_vms() {
        let (rt, rid) = parse_resource_from_path("/api/v1/vms/abc-123-def");
        assert_eq!(rt, "vm");
        assert_eq!(rid, Some("abc-123-def".to_string()));
    }

    #[test]
    fn test_parse_resource_hosts_heartbeat() {
        let (rt, rid) = parse_resource_from_path("/api/v1/hosts/heartbeat");
        assert_eq!(rt, "host");
        assert_eq!(rid, None); // "heartbeat" is not an ID
    }

    #[test]
    fn test_parse_resource_root() {
        let (rt, rid) = parse_resource_from_path("/api/v1/vms");
        assert_eq!(rt, "vm");
        assert_eq!(rid, None);
    }

    #[test]
    fn test_method_to_action_special() {
        assert_eq!(
            method_to_action(&Method::POST, "/api/v1/auth/login"),
            "login"
        );
        assert_eq!(
            method_to_action(&Method::POST, "/api/v1/vms/x/start"),
            "start"
        );
        assert_eq!(
            method_to_action(&Method::POST, "/api/v1/vms/x/stop"),
            "stop"
        );
        assert_eq!(
            method_to_action(&Method::POST, "/api/v1/guest/vms/x/freeze"),
            "freeze"
        );
        assert_eq!(
            method_to_action(&Method::PUT, "/api/v1/users/x/password"),
            "change_password"
        );
    }

    #[test]
    fn test_method_to_action_generic() {
        assert_eq!(method_to_action(&Method::POST, "/api/v1/vms"), "create");
        assert_eq!(method_to_action(&Method::PUT, "/api/v1/vms/x"), "update");
        assert_eq!(method_to_action(&Method::DELETE, "/api/v1/vms/x"), "delete");
    }

    #[test]
    fn test_singularize() {
        assert_eq!(singularize("vms"), "vm");
        assert_eq!(singularize("hosts"), "host");
        assert_eq!(singularize("users"), "user");
        assert_eq!(singularize("ha"), "ha");
        assert_eq!(singularize("unknown_thing"), "unknown_thing");
    }
}
