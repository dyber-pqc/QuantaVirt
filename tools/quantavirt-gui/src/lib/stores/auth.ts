// ===========================================================================
// QuantaVirt GUI — Auth Store (JWT token management)
// File: tools/quantavirt-gui/src/lib/stores/auth.ts
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================

import { writable, derived } from 'svelte/store';

// --- Types ---

interface AuthState {
  token: string | null;
  username: string | null;
  role: string | null;
  expiresAt: number | null; // Unix timestamp
}

// --- Store ---

const initialState: AuthState = {
  token: null,
  username: null,
  role: null,
  expiresAt: null,
};

export const auth = writable<AuthState>(initialState);

export const isAuthenticated = derived(auth, ($auth) => {
  if (!$auth.token) return false;
  if ($auth.expiresAt && Date.now() / 1000 > $auth.expiresAt) return false;
  return true;
});

export const isAdmin = derived(auth, ($auth) => $auth.role === 'admin');

// --- Actions ---

/** Parse JWT claims (base64url decode the payload) */
function parseJwtClaims(token: string): Record<string, any> | null {
  try {
    const parts = token.split('.');
    if (parts.length !== 3) return null;
    const payload = parts[1].replace(/-/g, '+').replace(/_/g, '/');
    const decoded = atob(payload);
    return JSON.parse(decoded);
  } catch {
    return null;
  }
}

/** Login with username/password */
export async function login(apiUrl: string, username: string, password: string): Promise<boolean> {
  try {
    const resp = await fetch(`${apiUrl}/api/v1/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password }),
    });

    if (!resp.ok) {
      return false;
    }

    const data = await resp.json();
    const token = data.token as string;
    const claims = parseJwtClaims(token);

    auth.set({
      token,
      username: claims?.username || username,
      role: claims?.role || 'user',
      expiresAt: claims?.exp || null,
    });

    // Persist token to localStorage
    if (typeof localStorage !== 'undefined') {
      localStorage.setItem('quantavirt_token', token);
    }

    return true;
  } catch {
    return false;
  }
}

/** Logout — clear token and state */
export function logout(): void {
  auth.set(initialState);
  if (typeof localStorage !== 'undefined') {
    localStorage.removeItem('quantavirt_token');
  }
}

/** Restore session from localStorage */
export function restoreSession(): void {
  if (typeof localStorage === 'undefined') return;

  const token = localStorage.getItem('quantavirt_token');
  if (!token) return;

  const claims = parseJwtClaims(token);
  if (!claims) return;

  // Check expiry
  if (claims.exp && Date.now() / 1000 > claims.exp) {
    localStorage.removeItem('quantavirt_token');
    return;
  }

  auth.set({
    token,
    username: claims.username || null,
    role: claims.role || 'user',
    expiresAt: claims.exp || null,
  });
}

/** Get the current auth token (for API requests) */
export function getToken(): string | null {
  let token: string | null = null;
  auth.subscribe(($auth) => { token = $auth.token; })();
  return token;
}
