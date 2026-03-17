// ===========================================================================
// QuantaCenter API Error Responses
// File: tools/quantacenter/src/api/error.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
//
// Standardized error response format with error codes and request IDs.
// ===========================================================================

use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde::Serialize;

/// Standardized API error body.
#[derive(Debug, Serialize)]
pub struct ApiErrorBody {
    pub error: ApiErrorDetail,
}

#[derive(Debug, Serialize)]
pub struct ApiErrorDetail {
    /// Machine-readable error code (e.g. "RESOURCE_NOT_FOUND").
    pub code: &'static str,
    /// Human-readable error message.
    pub message: String,
    /// Request ID from the x-request-id header (if present).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
}

// ---------------------------------------------------------------------------
// Error codes
// ---------------------------------------------------------------------------

pub const RESOURCE_NOT_FOUND: &str = "RESOURCE_NOT_FOUND";
pub const RESOURCE_CONFLICT: &str = "RESOURCE_CONFLICT";
pub const VALIDATION_ERROR: &str = "VALIDATION_ERROR";
pub const INTERNAL_ERROR: &str = "INTERNAL_ERROR";
pub const UNAUTHORIZED: &str = "UNAUTHORIZED";
pub const FORBIDDEN: &str = "FORBIDDEN";
pub const RATE_LIMITED: &str = "RATE_LIMITED";
pub const SERVICE_UNAVAILABLE: &str = "SERVICE_UNAVAILABLE";

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Build a standard error response tuple.
pub fn api_error(
    status: StatusCode,
    code: &'static str,
    message: impl Into<String>,
    request_id: Option<String>,
) -> (StatusCode, Json<ApiErrorBody>) {
    (
        status,
        Json(ApiErrorBody {
            error: ApiErrorDetail {
                code,
                message: message.into(),
                request_id,
            },
        }),
    )
}

/// Extract the x-request-id header from the request.
pub fn extract_request_id(headers: &HeaderMap) -> Option<String> {
    headers
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
}
