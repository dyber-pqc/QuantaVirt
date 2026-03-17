// ===========================================================================
// QuantaCenter Pagination
// File: tools/quantacenter/src/db/pagination.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
//
// Reusable pagination types for all list endpoints.
// ===========================================================================

use serde::{Deserialize, Serialize};

/// Default page size when not specified.
const DEFAULT_LIMIT: i64 = 50;
/// Maximum allowed page size.
const MAX_LIMIT: i64 = 1000;

/// Query parameters for paginated list endpoints.
///
/// Accepted as `Query<PaginationParams>` in API handlers.
#[derive(Debug, Clone, Deserialize)]
pub struct PaginationParams {
    /// Maximum items to return (default 50, max 1000).
    pub limit: Option<i64>,
    /// Number of items to skip (default 0).
    pub offset: Option<i64>,
}

impl PaginationParams {
    /// Resolved limit, clamped to [1, MAX_LIMIT].
    pub fn limit(&self) -> i64 {
        self.limit
            .unwrap_or(DEFAULT_LIMIT)
            .max(1)
            .min(MAX_LIMIT)
    }

    /// Resolved offset, clamped to >= 0.
    pub fn offset(&self) -> i64 {
        self.offset.unwrap_or(0).max(0)
    }
}

impl Default for PaginationParams {
    fn default() -> Self {
        PaginationParams {
            limit: Some(DEFAULT_LIMIT),
            offset: Some(0),
        }
    }
}

/// Paginated response wrapper.
///
/// Returned as `Json<PaginatedResponse<T>>` from API handlers.
#[derive(Debug, Clone, Serialize)]
pub struct PaginatedResponse<T: Serialize> {
    /// The page of results.
    pub data: Vec<T>,
    /// Total number of matching items across all pages.
    pub total: i64,
    /// The limit that was applied.
    pub limit: i64,
    /// The offset that was applied.
    pub offset: i64,
}

impl<T: Serialize> PaginatedResponse<T> {
    pub fn new(data: Vec<T>, total: i64, params: &PaginationParams) -> Self {
        PaginatedResponse {
            data,
            total,
            limit: params.limit(),
            offset: params.offset(),
        }
    }
}
