// ===========================================================================
// QuantaCenter RBAC — Role-Based Access Control
// File: tools/quantacenter/src/api/rbac.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
//
// Phase 4B: Method-aware RBAC middleware applied per route group.
// The auth middleware (Phase 4A) inserts Claims into request extensions;
// these middleware functions read those claims and enforce the permission
// matrix before the handler runs.
//
// Permission Matrix:
//
// | Resource Group              | GET (read)   | POST/PUT/DELETE (write) |
// |-----------------------------|--------------|------------------------|
// | users (self + admin)        | per-handler  | per-handler            |
// | cluster, crypto             | viewer       | —                      |
// | hosts, vms, storage,        |              |                        |
// |   networks, migrations,     |              |                        |
// |   images, stacks, metrics,  |              |                        |
// |   san, sdn, guest           | viewer       | operator               |
// | ha, drs, dr                 | viewer       | admin                  |
// ===========================================================================

use super::auth::Claims;
use axum::{
    extract::Request,
    http::{Method, StatusCode},
    middleware::Next,
    response::Response,
    Extension, Json,
};

type RbacError = (StatusCode, Json<serde_json::Value>);

fn forbidden(msg: &str) -> RbacError {
    (
        StatusCode::FORBIDDEN,
        Json(serde_json::json!({"error": msg})),
    )
}

fn unauthorized() -> RbacError {
    (
        StatusCode::UNAUTHORIZED,
        Json(serde_json::json!({"error": "Authentication required"})),
    )
}

/// Role hierarchy: admin (3) > operator (2) > viewer (1)
fn role_level(role: &str) -> u8 {
    match role {
        "admin" => 3,
        "operator" => 2,
        "viewer" => 1,
        _ => 0,
    }
}

/// Check if a role meets or exceeds the minimum required.
fn check_role(claims: &Claims, min_role: &str) -> Result<(), RbacError> {
    if role_level(&claims.role) >= role_level(min_role) {
        Ok(())
    } else {
        Err(forbidden(&format!(
            "Insufficient permissions. Your role '{}' requires at least '{}' for this operation.",
            claims.role, min_role
        )))
    }
}

/// Determine if a request method is a read operation.
fn is_read_method(method: &Method) -> bool {
    matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS)
}

// ---------------------------------------------------------------------------
// Middleware: operator+ for writes, viewer+ for reads
// Used by: hosts, vms, storage, networks, migrations, images, stacks,
//          metrics, san, sdn, guest
// ---------------------------------------------------------------------------

/// RBAC layer: operator+ required for write operations, viewer+ for reads.
pub async fn operator_write_viewer_read(
    request: Request,
    next: Next,
) -> Result<Response, RbacError> {
    let claims = request
        .extensions()
        .get::<Claims>()
        .cloned()
        .ok_or_else(unauthorized)?;

    let min_role = if is_read_method(request.method()) {
        "viewer"
    } else {
        "operator"
    };

    check_role(&claims, min_role)?;
    Ok(next.run(request).await)
}

// ---------------------------------------------------------------------------
// Middleware: admin for writes, viewer+ for reads
// Used by: ha, drs, dr (cluster-critical configuration)
// ---------------------------------------------------------------------------

/// RBAC layer: admin required for write operations, viewer+ for reads.
pub async fn admin_write_viewer_read(request: Request, next: Next) -> Result<Response, RbacError> {
    let claims = request
        .extensions()
        .get::<Claims>()
        .cloned()
        .ok_or_else(unauthorized)?;

    let min_role = if is_read_method(request.method()) {
        "viewer"
    } else {
        "admin"
    };

    check_role(&claims, min_role)?;
    Ok(next.run(request).await)
}

// ---------------------------------------------------------------------------
// API: Permission info endpoint
// ---------------------------------------------------------------------------

/// Returns the full permission matrix and the current user's effective permissions.
/// Mounted at GET /api/v1/auth/permissions.
pub async fn get_permissions(Extension(claims): Extension<Claims>) -> Json<serde_json::Value> {
    let user_role = &claims.role;
    let level = role_level(user_role);

    // Build per-resource effective permissions for the current user
    let operator_level = role_level("operator");
    let admin_level = role_level("admin");

    // Helper: determine if the user can read/write a given resource group
    let can_read = true; // All authenticated users (viewer+) can read
    let can_write_operator = level >= operator_level;
    let can_write_admin = level >= admin_level;

    Json(serde_json::json!({
        "user": {
            "user_id": claims.sub,
            "username": claims.username,
            "role": claims.role,
        },
        "effective_permissions": {
            "hosts":       { "read": can_read, "write": can_write_operator },
            "vms":         { "read": can_read, "write": can_write_operator },
            "storage":     { "read": can_read, "write": can_write_operator },
            "networks":    { "read": can_read, "write": can_write_operator },
            "migrations":  { "read": can_read, "write": can_write_operator },
            "images":      { "read": can_read, "write": can_write_operator },
            "stacks":      { "read": can_read, "write": can_write_operator },
            "metrics":     { "read": can_read, "write": can_write_operator },
            "san":         { "read": can_read, "write": can_write_operator },
            "sdn":         { "read": can_read, "write": can_write_operator },
            "guest":       { "read": can_read, "write": can_write_operator },
            "ha":          { "read": can_read, "write": can_write_admin },
            "drs":         { "read": can_read, "write": can_write_admin },
            "dr":          { "read": can_read, "write": can_write_admin },
            "policies":    { "read": can_read, "write": can_write_admin },
            "users":       { "read": can_write_admin, "write": can_write_admin },
            "cluster":     { "read": can_read, "write": false },
            "crypto":      { "read": can_read, "write": false },
        },
        "roles": ["admin", "operator", "viewer"],
        "hierarchy": "admin > operator > viewer",
        "permissions": {
            "users": {
                "description": "User management (CRUD, API keys)",
                "read": "admin (or self)",
                "write": "admin (or self for password/email)"
            },
            "cluster": {
                "description": "Cluster status, health, events",
                "read": "viewer",
                "write": null
            },
            "crypto": {
                "description": "PQC cryptography status",
                "read": "viewer",
                "write": null
            },
            "hosts": {
                "description": "Host maintenance and removal (adding a host, changing its address and agent credentials: admin)",
                "read": "viewer",
                "write": "operator"
            },
            "vms": {
                "description": "VM create, start, stop, destroy",
                "read": "viewer",
                "write": "operator"
            },
            "storage": {
                "description": "Disk create, attach, detach, delete",
                "read": "viewer",
                "write": "operator"
            },
            "networks": {
                "description": "Network summary",
                "read": "viewer",
                "write": "operator"
            },
            "migrations": {
                "description": "VM live migration",
                "read": "viewer",
                "write": "operator"
            },
            "images": {
                "description": "Image registry (create, tag, delete, upload)",
                "read": "viewer",
                "write": "operator"
            },
            "stacks": {
                "description": "IaC stacks (apply, plan, destroy)",
                "read": "viewer",
                "write": "operator"
            },
            "metrics": {
                "description": "Metrics query, alert rules",
                "read": "viewer",
                "write": "operator"
            },
            "san": {
                "description": "QuantaSAN pools and volumes",
                "read": "viewer",
                "write": "operator"
            },
            "sdn": {
                "description": "QuantaNet networks, ports, security groups",
                "read": "viewer",
                "write": "operator"
            },
            "guest": {
                "description": "Guest agent operations (shutdown, exec, freeze)",
                "read": "viewer",
                "write": "operator"
            },
            "ha": {
                "description": "High availability configuration",
                "read": "viewer",
                "write": "admin"
            },
            "drs": {
                "description": "Dynamic resource scheduling configuration",
                "read": "viewer",
                "write": "admin"
            },
            "dr": {
                "description": "Disaster recovery pairs and failover",
                "read": "viewer",
                "write": "admin"
            },
            "policies": {
                "description": "Policy engine — admission control and compliance rules",
                "read": "viewer",
                "write": "admin"
            }
        }
    }))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn make_claims(role: &str) -> Claims {
        Claims {
            sub: "test-user".into(),
            username: "tester".into(),
            role: role.into(),
            exp: usize::MAX,
            iat: 0,
        }
    }

    #[test]
    fn test_role_hierarchy() {
        assert!(role_level("admin") > role_level("operator"));
        assert!(role_level("operator") > role_level("viewer"));
        assert!(role_level("viewer") > role_level("unknown"));
        assert_eq!(role_level("admin"), 3);
        assert_eq!(role_level("operator"), 2);
        assert_eq!(role_level("viewer"), 1);
        assert_eq!(role_level("hacker"), 0);
    }

    #[test]
    fn test_check_role_admin_can_do_everything() {
        let claims = make_claims("admin");
        assert!(check_role(&claims, "admin").is_ok());
        assert!(check_role(&claims, "operator").is_ok());
        assert!(check_role(&claims, "viewer").is_ok());
    }

    #[test]
    fn test_check_role_operator_limits() {
        let claims = make_claims("operator");
        assert!(check_role(&claims, "admin").is_err());
        assert!(check_role(&claims, "operator").is_ok());
        assert!(check_role(&claims, "viewer").is_ok());
    }

    #[test]
    fn test_check_role_viewer_limits() {
        let claims = make_claims("viewer");
        assert!(check_role(&claims, "admin").is_err());
        assert!(check_role(&claims, "operator").is_err());
        assert!(check_role(&claims, "viewer").is_ok());
    }

    #[test]
    fn test_is_read_method() {
        assert!(is_read_method(&Method::GET));
        assert!(is_read_method(&Method::HEAD));
        assert!(is_read_method(&Method::OPTIONS));
        assert!(!is_read_method(&Method::POST));
        assert!(!is_read_method(&Method::PUT));
        assert!(!is_read_method(&Method::DELETE));
        assert!(!is_read_method(&Method::PATCH));
    }

    #[test]
    fn test_permission_matrix_operator_write() {
        // Simulate what operator_write_viewer_read does
        let viewer = make_claims("viewer");
        let operator = make_claims("operator");
        let admin = make_claims("admin");

        // Read: viewer+ allowed
        assert!(check_role(&viewer, "viewer").is_ok());
        assert!(check_role(&operator, "viewer").is_ok());
        assert!(check_role(&admin, "viewer").is_ok());

        // Write: operator+ required
        assert!(check_role(&viewer, "operator").is_err()); // viewer denied
        assert!(check_role(&operator, "operator").is_ok()); // operator allowed
        assert!(check_role(&admin, "operator").is_ok()); // admin allowed
    }

    #[test]
    fn test_permission_matrix_admin_write() {
        // Simulate what admin_write_viewer_read does
        let viewer = make_claims("viewer");
        let operator = make_claims("operator");
        let admin = make_claims("admin");

        // Read: viewer+ allowed
        assert!(check_role(&viewer, "viewer").is_ok());
        assert!(check_role(&operator, "viewer").is_ok());
        assert!(check_role(&admin, "viewer").is_ok());

        // Write: admin required
        assert!(check_role(&viewer, "admin").is_err()); // viewer denied
        assert!(check_role(&operator, "admin").is_err()); // operator denied
        assert!(check_role(&admin, "admin").is_ok()); // admin allowed
    }
}
