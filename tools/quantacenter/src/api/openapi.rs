// ===========================================================================
// QuantaCenter OpenAPI Specification
// File: tools/quantacenter/src/api/openapi.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
//
// Serves the OpenAPI 3.0 specification as JSON at /api/v1/openapi.json.
// ===========================================================================

use axum::http::header;
use axum::response::IntoResponse;

/// GET /api/v1/openapi.json — OpenAPI 3.0 specification.
pub async fn openapi_handler() -> impl IntoResponse {
    let spec = include_str!("../../openapi.json");
    (
        [(header::CONTENT_TYPE, "application/json")],
        spec,
    )
}
