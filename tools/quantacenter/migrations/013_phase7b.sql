-- ===========================================================================
-- Phase 7B: OIDC SSO — Auth State & Device Authorization Grants
-- File: migrations/013_phase7b.sql
-- Copyright (c) 2024 Dyber, Inc.
-- SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
-- ===========================================================================

-- OIDC auth states: PKCE verifier + nonce for Authorization Code flow.
-- One-time use, short TTL (10 minutes).
CREATE TABLE IF NOT EXISTS oidc_auth_states (
    id              TEXT PRIMARY KEY,       -- random state parameter
    provider_id     TEXT NOT NULL REFERENCES auth_providers(id) ON DELETE CASCADE,
    pkce_verifier   TEXT NOT NULL,
    nonce           TEXT NOT NULL,
    redirect_uri    TEXT NOT NULL,
    created_at      TEXT NOT NULL DEFAULT NOW(),
    expires_at      TEXT NOT NULL
);

-- Device authorization grants (RFC 8628) for CLI-based OIDC login.
-- CLI polls until status changes from 'pending' to 'authorized' or 'expired'.
CREATE TABLE IF NOT EXISTS device_auth_grants (
    device_code         TEXT PRIMARY KEY,
    user_code           TEXT NOT NULL UNIQUE,
    provider_id         TEXT NOT NULL REFERENCES auth_providers(id) ON DELETE CASCADE,
    verification_uri    TEXT NOT NULL,
    user_id             TEXT REFERENCES users(id) ON DELETE SET NULL,
    status              TEXT NOT NULL DEFAULT 'pending',   -- pending, authorized, expired, consumed
    created_at          TEXT NOT NULL DEFAULT NOW(),
    expires_at          TEXT NOT NULL
);
