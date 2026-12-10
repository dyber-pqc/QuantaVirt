// ===========================================================================
// QuantaCenter login brute-force protection
// File: tools/quantacenter/src/api/login_throttle.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// The per-user API rate limiter runs after authentication, so it does not
// protect `/auth/login`. This counts failed password logins:
//
// - per username: the first USER_FREE_FAILURES failures in a window are
//   free; each further failure locks the username for BASE_LOCK, doubling
//   up to MAX_LOCK. A success clears the count.
// - per client IP: IP_MAX_FAILURES failures in a window lock that address
//   until the window ends, so one client cannot spray many usernames.
//
// A locked login is refused with 429 before the password is checked. Note
// that anyone can lock a username for up to MAX_LOCK by failing on purpose;
// that is the usual trade-off for stopping online guessing. Behind a reverse
// proxy every client has the proxy's address, which shares the IP budget.
//
// State is in memory: it resets when QuantaCenter restarts, and each
// QuantaCenter instance counts separately.

use std::collections::HashMap;
use std::hash::Hash;
use std::net::IpAddr;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

pub const WINDOW: Duration = Duration::from_secs(15 * 60);
pub const USER_FREE_FAILURES: u32 = 5;
pub const BASE_LOCK: Duration = Duration::from_secs(30);
pub const MAX_LOCK: Duration = Duration::from_secs(15 * 60);
pub const IP_MAX_FAILURES: u32 = 100;
/// Bound on tracked usernames / addresses (an attacker controls both).
const MAX_ENTRIES: usize = 100_000;
const MAX_USERNAME_LEN: usize = 256;

pub static LOGIN_THROTTLE: LazyLock<LoginThrottle> = LazyLock::new(LoginThrottle::default);

#[derive(Debug, Clone, Copy)]
struct Entry {
    failures: u32,
    window_start: Instant,
    locked_until: Option<Instant>,
}

impl Entry {
    fn new(now: Instant) -> Self {
        Entry {
            failures: 0,
            window_start: now,
            locked_until: None,
        }
    }

    fn locked(&self, now: Instant) -> Option<Duration> {
        self.locked_until
            .filter(|until| *until > now)
            .map(|until| until - now)
    }

    fn stale(&self, now: Instant) -> bool {
        self.locked(now).is_none() && now.duration_since(self.window_start) >= WINDOW
    }
}

#[derive(Default)]
pub struct LoginThrottle {
    users: Mutex<HashMap<String, Entry>>,
    ips: Mutex<HashMap<IpAddr, Entry>>,
}

fn user_key(username: &str) -> String {
    username
        .chars()
        .take(MAX_USERNAME_LEN)
        .collect::<String>()
        .to_lowercase()
}

fn bump<K: Eq + Hash>(map: &mut HashMap<K, Entry>, key: K, now: Instant) -> &mut Entry {
    if map.len() >= MAX_ENTRIES {
        map.retain(|_, e| !e.stale(now));
        if map.len() >= MAX_ENTRIES {
            // Still full of live entries: forget them rather than grow
            // without bound.
            map.clear();
        }
    }
    let e = map.entry(key).or_insert_with(|| Entry::new(now));
    if e.stale(now) {
        *e = Entry::new(now);
    }
    e.failures += 1;
    e
}

impl LoginThrottle {
    /// `Err(retry_after)` if this login must be refused without checking
    /// the password.
    pub fn check(&self, username: &str, ip: Option<IpAddr>, now: Instant) -> Result<(), Duration> {
        let mut wait = Duration::ZERO;
        if let Some(e) = self.users.lock().unwrap().get(&user_key(username)) {
            wait = wait.max(e.locked(now).unwrap_or_default());
        }
        if let Some(ip) = ip {
            if let Some(e) = self.ips.lock().unwrap().get(&ip) {
                wait = wait.max(e.locked(now).unwrap_or_default());
            }
        }
        if wait.is_zero() {
            Ok(())
        } else {
            Err(wait)
        }
    }

    pub fn record_failure(&self, username: &str, ip: Option<IpAddr>, now: Instant) {
        {
            let mut users = self.users.lock().unwrap();
            let e = bump(&mut users, user_key(username), now);
            if e.failures > USER_FREE_FAILURES {
                let extra = (e.failures - USER_FREE_FAILURES - 1).min(16);
                let lock = BASE_LOCK.saturating_mul(1u32 << extra).min(MAX_LOCK);
                e.locked_until = Some(now + lock);
            }
        }
        if let Some(ip) = ip {
            let mut ips = self.ips.lock().unwrap();
            let e = bump(&mut ips, ip, now);
            if e.failures >= IP_MAX_FAILURES {
                e.locked_until = Some(e.window_start + WINDOW);
            }
        }
    }

    /// A successful login clears the username's failures (not the IP's).
    pub fn record_success(&self, username: &str) {
        self.users.lock().unwrap().remove(&user_key(username));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> Option<IpAddr> {
        Some(s.parse().unwrap())
    }

    #[test]
    fn free_failures_then_lock_that_doubles() {
        let t = LoginThrottle::default();
        let now = Instant::now();
        for _ in 0..USER_FREE_FAILURES {
            assert!(t.check("alice", None, now).is_ok());
            t.record_failure("alice", None, now);
        }
        assert!(t.check("alice", None, now).is_ok());
        t.record_failure("alice", None, now);
        assert_eq!(t.check("alice", None, now), Err(BASE_LOCK));
        // Usernames are case-insensitive for counting.
        assert!(t.check("ALICE", None, now).is_err());
        // Another user is not affected.
        assert!(t.check("bob", None, now).is_ok());

        let later = now + BASE_LOCK;
        assert!(t.check("alice", None, later).is_ok());
        t.record_failure("alice", None, later);
        assert_eq!(t.check("alice", None, later), Err(BASE_LOCK * 2));
    }

    #[test]
    fn lock_is_capped() {
        let t = LoginThrottle::default();
        let now = Instant::now();
        for _ in 0..60 {
            t.record_failure("alice", None, now);
        }
        assert_eq!(t.check("alice", None, now), Err(MAX_LOCK));
    }

    #[test]
    fn success_clears_the_username() {
        let t = LoginThrottle::default();
        let now = Instant::now();
        for _ in 0..=USER_FREE_FAILURES {
            t.record_failure("alice", None, now);
        }
        assert!(t.check("alice", None, now).is_err());
        t.record_success("alice");
        assert!(t.check("alice", None, now).is_ok());
    }

    #[test]
    fn failures_expire_after_the_window() {
        let t = LoginThrottle::default();
        let now = Instant::now();
        for _ in 0..USER_FREE_FAILURES {
            t.record_failure("alice", None, now);
        }
        let later = now + WINDOW;
        t.record_failure("alice", None, later);
        assert!(t.check("alice", None, later).is_ok());
    }

    #[test]
    fn one_address_cannot_spray_usernames() {
        let t = LoginThrottle::default();
        let now = Instant::now();
        for i in 0..IP_MAX_FAILURES {
            assert!(t.check(&format!("user{i}"), ip("203.0.113.7"), now).is_ok());
            t.record_failure(&format!("user{i}"), ip("203.0.113.7"), now);
        }
        let wait = t.check("fresh-user", ip("203.0.113.7"), now).unwrap_err();
        assert_eq!(wait, WINDOW);
        assert!(t.check("fresh-user", ip("198.51.100.1"), now).is_ok());
        assert!(t
            .check("fresh-user", ip("203.0.113.7"), now + WINDOW)
            .is_ok());
    }
}
