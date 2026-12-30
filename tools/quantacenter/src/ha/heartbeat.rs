// ===========================================================================
// QuantaCenter HA Failure Detection
// File: tools/quantacenter/src/ha/heartbeat.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// A host's `last_seen` advances on every heartbeat it sends and every poll
// QuantaCenter makes of it. From the time since then:
//
//   online / offline / suspect --(suspect_after)--> suspect
//                              --(faulted_after)--> faulted
//   suspect / offline / faulted --(seen again)--> online
//
// QuantaCenter only counts time it was watching: after it was stopped, or
// could not reach its database, every host's `last_seen` is old, and that says
// nothing about the hosts. A host goes down the ladder by the shorter of its
// own silence and the time QuantaCenter has been watching without a break.
//
// `faulted` hosts are fenced (fence.rs); `fencing` and `fenced` hosts and
// hosts in `maintenance` are not touched here.

use chrono::{DateTime, Utc};

/// Seconds since `last_seen`; `None` if the host never checked in or the
/// timestamp does not parse.
pub fn age_secs(last_seen: Option<&str>, now: &DateTime<Utc>) -> Option<i64> {
    let last: DateTime<Utc> = last_seen?.parse().ok()?;
    Some(now.signed_duration_since(last).num_seconds().max(0))
}

/// The state a host moves to, if any, given the time since it was last
/// seen and the time QuantaCenter has been watching.
pub fn next_state(
    current: &str,
    age_secs: Option<i64>,
    watched_secs: i64,
    suspect_after: u64,
    faulted_after: u64,
) -> Option<&'static str> {
    let age = age_secs?;
    let (suspect_after, faulted_after) = (suspect_after as i64, faulted_after as i64);
    let silent = age.min(watched_secs);
    let target = if age < suspect_after {
        "online"
    } else if silent >= faulted_after {
        "faulted"
    } else if silent >= suspect_after {
        "suspect"
    } else {
        // Silent, but QuantaCenter has not watched long enough to say.
        return None;
    };
    match current {
        "online" | "offline" | "suspect" => (target != current).then_some(target),
        // A faulted host that has not been fenced yet and checks in again
        // is simply back.
        "faulted" => (target == "online").then_some("online"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    #[test]
    fn age_from_last_seen() {
        let now = Utc::now();
        assert_eq!(age_secs(None, &now), None);
        assert_eq!(age_secs(Some("garbage"), &now), None);
        let t = (now - Duration::seconds(42)).to_rfc3339();
        assert_eq!(age_secs(Some(&t), &now), Some(42));
        // Clock skew: a timestamp in the future counts as just seen.
        let t = (now + Duration::seconds(5)).to_rfc3339();
        assert_eq!(age_secs(Some(&t), &now), Some(0));
    }

    #[test]
    fn transitions() {
        let s = |cur, age| next_state(cur, Some(age), 1_000_000, 20, 45);
        assert_eq!(s("online", 5), None);
        assert_eq!(s("online", 20), Some("suspect"));
        assert_eq!(s("online", 45), Some("faulted"));
        assert_eq!(s("suspect", 30), None);
        assert_eq!(s("suspect", 2), Some("online"));
        assert_eq!(s("suspect", 50), Some("faulted"));
        // The poller's "offline" is treated like suspect.
        assert_eq!(s("offline", 2), Some("online"));
        assert_eq!(s("offline", 25), Some("suspect"));
        assert_eq!(s("offline", 60), Some("faulted"));
        // Faulted only returns to online; never back to suspect.
        assert_eq!(s("faulted", 2), Some("online"));
        assert_eq!(s("faulted", 30), None);
        assert_eq!(s("faulted", 300), None);
    }

    #[test]
    fn sticky_states_are_left_alone() {
        for st in ["maintenance", "fencing", "fenced", "registering"] {
            assert_eq!(next_state(st, Some(1000), 1000, 20, 45), None, "{st}");
            assert_eq!(next_state(st, Some(0), 1000, 20, 45), None, "{st}");
        }
        // Never checked in: no decision.
        assert_eq!(next_state("online", None, 1000, 20, 45), None);
    }

    /// QuantaCenter was down for ten minutes: nobody is at fault for that.
    #[test]
    fn silence_counts_only_while_watching() {
        let s = |cur, age, watched| next_state(cur, Some(age), watched, 20, 45);
        for st in ["online", "offline", "suspect", "faulted"] {
            assert_eq!(s(st, 600, 0), None, "{st}: just started");
            assert_eq!(s(st, 619, 19), None, "{st}");
        }
        // A host that checks in is back at once.
        assert_eq!(s("suspect", 1, 0), Some("online"));
        assert_eq!(s("faulted", 1, 0), Some("online"));
        // One that stays silent is found as after any other failure.
        assert_eq!(s("online", 620, 20), Some("suspect"));
        assert_eq!(s("suspect", 644, 44), None);
        assert_eq!(s("suspect", 645, 45), Some("faulted"));
        // Its own silence still has to be long enough.
        assert_eq!(s("online", 5, 600), None);
        assert_eq!(s("online", 30, 600), Some("suspect"));
    }
}
