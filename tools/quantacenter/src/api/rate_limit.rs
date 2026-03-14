// ===========================================================================
// QuantaCenter API Rate Limiting
// File: tools/quantacenter/src/api/rate_limit.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
//
// Phase 6D: Token-bucket rate limiter as axum middleware.
// Per-user (keyed by Claims.sub), in-memory (resets on restart).
// Returns HTTP 429 Too Many Requests with Retry-After header.
// ===========================================================================

use super::AppState;
use crate::api::auth::Claims;
use crate::config::RateLimitConfig;
use axum::{
    extract::{Request, State},
    http::{HeaderValue, StatusCode},
    middleware::Next,
    response::Response,
};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::Mutex;

// ---------------------------------------------------------------------------
// Token Bucket
// ---------------------------------------------------------------------------

/// Per-user token bucket for rate limiting.
#[derive(Debug, Clone)]
struct TokenBucket {
    /// Available tokens (can exceed rate due to burst).
    tokens: f64,
    /// Last time tokens were replenished.
    last_refill: std::time::Instant,
}

impl TokenBucket {
    fn new(burst: u32) -> Self {
        TokenBucket {
            tokens: burst as f64,
            last_refill: std::time::Instant::now(),
        }
    }

    /// Refill tokens based on elapsed time and consume one.
    /// Returns `true` if the request is allowed.
    fn try_consume(&mut self, rate_per_sec: f64, max_tokens: f64) -> bool {
        let now = std::time::Instant::now();
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        self.last_refill = now;

        // Refill tokens (capped at max)
        self.tokens = (self.tokens + elapsed * rate_per_sec).min(max_tokens);

        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// Seconds until one token is available.
    fn retry_after(&self, rate_per_sec: f64) -> u64 {
        if rate_per_sec <= 0.0 {
            return 60;
        }
        let needed = 1.0 - self.tokens;
        if needed <= 0.0 {
            return 0;
        }
        (needed / rate_per_sec).ceil() as u64
    }
}

// ---------------------------------------------------------------------------
// Rate Limiter State (shared across all requests)
// ---------------------------------------------------------------------------

/// In-memory rate limiter state. Keyed by user ID (Claims.sub).
/// Anonymous requests (no claims) use a shared "anonymous" bucket.
#[derive(Clone)]
pub struct RateLimiter {
    config: RateLimitConfig,
    buckets: Arc<Mutex<HashMap<String, TokenBucket>>>,
}

impl RateLimiter {
    pub fn new(config: RateLimitConfig) -> Self {
        RateLimiter {
            config,
            buckets: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Try to consume a token for the given user. Returns Ok(()) or
    /// Err(retry_after_secs) if rate limited.
    async fn check(&self, user_key: &str) -> Result<(), u64> {
        if !self.config.enabled {
            return Ok(());
        }

        let rate_per_sec = self.config.requests_per_minute as f64 / 60.0;
        let max_tokens =
            (self.config.requests_per_minute + self.config.burst) as f64;

        let mut buckets = self.buckets.lock().await;
        let bucket = buckets
            .entry(user_key.to_string())
            .or_insert_with(|| TokenBucket::new(self.config.requests_per_minute + self.config.burst));

        if bucket.try_consume(rate_per_sec, max_tokens) {
            Ok(())
        } else {
            Err(bucket.retry_after(rate_per_sec))
        }
    }

    /// Periodic cleanup of stale buckets (users who haven't made requests).
    /// Call this from a background task to prevent unbounded memory growth.
    pub async fn cleanup_stale(&self, max_idle_secs: u64) {
        let mut buckets = self.buckets.lock().await;
        let now = std::time::Instant::now();
        buckets.retain(|_, bucket| {
            now.duration_since(bucket.last_refill).as_secs() < max_idle_secs
        });
    }

    /// Number of tracked users (for metrics/debugging).
    pub async fn tracked_users(&self) -> usize {
        self.buckets.lock().await.len()
    }
}

// ---------------------------------------------------------------------------
// Axum Middleware
// ---------------------------------------------------------------------------

/// Rate limiting middleware. Runs AFTER auth (needs Claims).
/// If rate limited, returns 429 with Retry-After header and JSON error body.
pub async fn rate_limit_middleware(
    State(state): State<Arc<AppState>>,
    request: Request,
    next: Next,
) -> Response {
    // Skip if disabled
    if !state.rate_limit_config.enabled {
        return next.run(request).await;
    }

    // Extract user key from claims (or "anonymous" for unauthenticated)
    let user_key = request
        .extensions()
        .get::<Claims>()
        .map(|c| c.sub.clone())
        .unwrap_or_else(|| "anonymous".to_string());

    match state.rate_limiter.check(&user_key).await {
        Ok(()) => next.run(request).await,
        Err(retry_after) => {
            let body = serde_json::json!({
                "error": "Too many requests. Please slow down.",
                "retry_after_secs": retry_after,
            });

            let mut response = Response::new(axum::body::Body::from(
                serde_json::to_string(&body).unwrap_or_default(),
            ));
            *response.status_mut() = StatusCode::TOO_MANY_REQUESTS;
            response.headers_mut().insert(
                "retry-after",
                HeaderValue::from_str(&retry_after.to_string()).unwrap_or_else(|_| {
                    HeaderValue::from_static("60")
                }),
            );
            response.headers_mut().insert(
                "content-type",
                HeaderValue::from_static("application/json"),
            );
            response
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_token_bucket_allows_burst() {
        let mut bucket = TokenBucket::new(5);
        let rate_per_sec = 1.0; // 60 per minute
        let max_tokens = 5.0;

        // Should allow up to burst (5 tokens)
        for _ in 0..5 {
            assert!(bucket.try_consume(rate_per_sec, max_tokens));
        }
        // 6th should be denied (no time to refill)
        assert!(!bucket.try_consume(rate_per_sec, max_tokens));
    }

    #[test]
    fn test_token_bucket_refills() {
        let mut bucket = TokenBucket::new(1);
        let rate_per_sec = 10.0; // fast refill for testing
        let max_tokens = 10.0;

        // Consume the initial token
        assert!(bucket.try_consume(rate_per_sec, max_tokens));
        // Immediately denied
        assert!(!bucket.try_consume(rate_per_sec, max_tokens));

        // Simulate time passing (hack: set last_refill back)
        bucket.last_refill = std::time::Instant::now() - std::time::Duration::from_secs(1);

        // Now should have refilled ~10 tokens
        assert!(bucket.try_consume(rate_per_sec, max_tokens));
    }

    #[test]
    fn test_token_bucket_caps_at_max() {
        let mut bucket = TokenBucket::new(5);
        let rate_per_sec = 100.0;
        let max_tokens = 5.0;

        // Even after long idle, tokens capped at max
        bucket.last_refill = std::time::Instant::now() - std::time::Duration::from_secs(60);
        assert!(bucket.try_consume(rate_per_sec, max_tokens));
        // After refill, should have min(5 + 6000, 5) = 5 tokens, consumed 1 → 4 left
        assert_eq!(bucket.tokens as u32, 4);
    }

    #[test]
    fn test_retry_after_calculation() {
        let mut bucket = TokenBucket::new(0); // start empty
        bucket.tokens = 0.0;
        let rate_per_sec = 5.0; // 300 per minute

        // Need 1 token, generating 5/sec → 0.2 sec → ceil to 1
        let retry = bucket.retry_after(rate_per_sec);
        assert_eq!(retry, 1);
    }

    #[tokio::test]
    async fn test_rate_limiter_disabled() {
        let limiter = RateLimiter::new(RateLimitConfig {
            enabled: false,
            requests_per_minute: 1,
            burst: 0,
        });

        // Should always allow when disabled
        for _ in 0..100 {
            assert!(limiter.check("user-1").await.is_ok());
        }
    }

    #[tokio::test]
    async fn test_rate_limiter_per_user() {
        let limiter = RateLimiter::new(RateLimitConfig {
            enabled: true,
            requests_per_minute: 60,
            burst: 2,
        });

        // User A gets burst allowance (60 + 2 = 62 tokens)
        for _ in 0..62 {
            assert!(limiter.check("user-a").await.is_ok());
        }
        // User A should be rate limited
        assert!(limiter.check("user-a").await.is_err());

        // User B should still have their own bucket
        assert!(limiter.check("user-b").await.is_ok());
    }

    #[tokio::test]
    async fn test_rate_limiter_cleanup() {
        let limiter = RateLimiter::new(RateLimitConfig {
            enabled: true,
            requests_per_minute: 300,
            burst: 50,
        });

        let _ = limiter.check("user-1").await;
        let _ = limiter.check("user-2").await;
        assert_eq!(limiter.tracked_users().await, 2);

        // Cleanup with very short idle threshold removes all
        limiter.cleanup_stale(0).await;
        assert_eq!(limiter.tracked_users().await, 0);
    }

    #[tokio::test]
    async fn test_rate_limiter_returns_retry_after() {
        let limiter = RateLimiter::new(RateLimitConfig {
            enabled: true,
            requests_per_minute: 60,
            burst: 1, // total 61 tokens
        });

        // Exhaust all tokens
        for _ in 0..61 {
            let _ = limiter.check("user-x").await;
        }

        // Next request should return Err with retry_after > 0
        let result = limiter.check("user-x").await;
        assert!(result.is_err());
        let retry_after = result.unwrap_err();
        assert!(retry_after >= 1);
    }
}
