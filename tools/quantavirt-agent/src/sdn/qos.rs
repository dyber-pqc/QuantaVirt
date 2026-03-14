// ===========================================================================
// QuantaNet QoS Enforcer
// File: tools/quantavirt-agent/src/sdn/qos.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// Quality of Service enforcement: token bucket rate limiting and
// traffic classification. Applied per-port (VM NIC) to enforce
// bandwidth guarantees and limits.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Instant;

/// QoS policy applied to a VM port.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QosPolicy {
    pub policy_id: String,
    pub port_id: u32,
    /// Maximum bandwidth in bits per second (0 = unlimited)
    pub max_bps: u64,
    /// Maximum packets per second (0 = unlimited)
    pub max_pps: u64,
    /// Burst size in bytes (token bucket capacity)
    pub burst_bytes: u64,
    /// Traffic class (for prioritization)
    pub traffic_class: TrafficClass,
}

/// Traffic classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TrafficClass {
    /// Best effort (default)
    BestEffort,
    /// Low latency (SSH, VoIP, interactive)
    LowLatency,
    /// Bulk transfer (backups, replication)
    Bulk,
    /// Real-time (live migration, storage sync)
    RealTime,
}

/// Token bucket state for rate limiting.
struct TokenBucket {
    tokens: f64,
    capacity: f64,
    rate_bps: f64,
    last_refill: Instant,
}

impl TokenBucket {
    fn new(rate_bps: u64, burst_bytes: u64) -> Self {
        let capacity = burst_bytes as f64;
        Self {
            tokens: capacity, // Start full
            capacity,
            rate_bps: rate_bps as f64 / 8.0, // Convert to bytes/sec
            last_refill: Instant::now(),
        }
    }

    /// Try to consume tokens for a packet. Returns true if allowed.
    fn consume(&mut self, bytes: u64) -> bool {
        self.refill();
        let needed = bytes as f64;
        if self.tokens >= needed {
            self.tokens -= needed;
            true
        } else {
            false
        }
    }

    /// Refill tokens based on elapsed time.
    fn refill(&mut self) {
        let now = Instant::now();
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        self.tokens = (self.tokens + self.rate_bps * elapsed).min(self.capacity);
        self.last_refill = now;
    }
}

/// QoS enforcement statistics per port.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct QosStats {
    pub packets_passed: u64,
    pub packets_throttled: u64,
    pub bytes_passed: u64,
    pub bytes_throttled: u64,
}

/// QoS enforcer managing per-port rate limiting.
pub struct QosEnforcer {
    policies: Mutex<HashMap<u32, QosPolicy>>,
    buckets: Mutex<HashMap<u32, TokenBucket>>,
    stats: Mutex<HashMap<u32, QosStats>>,
}

impl QosEnforcer {
    /// Create a new QoS enforcer.
    pub fn new() -> Self {
        Self {
            policies: Mutex::new(HashMap::new()),
            buckets: Mutex::new(HashMap::new()),
            stats: Mutex::new(HashMap::new()),
        }
    }

    /// Apply a QoS policy to a port.
    pub fn set_policy(&self, policy: QosPolicy) {
        let port_id = policy.port_id;
        let bucket = TokenBucket::new(policy.max_bps, policy.burst_bytes);

        let mut policies = self.policies.lock().unwrap();
        let mut buckets = self.buckets.lock().unwrap();
        let mut stats = self.stats.lock().unwrap();

        policies.insert(port_id, policy);
        buckets.insert(port_id, bucket);
        stats.entry(port_id).or_insert_with(QosStats::default);
    }

    /// Remove a QoS policy from a port.
    pub fn remove_policy(&self, port_id: u32) {
        let mut policies = self.policies.lock().unwrap();
        let mut buckets = self.buckets.lock().unwrap();
        policies.remove(&port_id);
        buckets.remove(&port_id);
    }

    /// Check if a packet of the given size is allowed through.
    /// Returns true if the packet should pass, false if throttled.
    pub fn check_packet(&self, port_id: u32, packet_bytes: u64) -> bool {
        let mut buckets = self.buckets.lock().unwrap();
        let mut stats = self.stats.lock().unwrap();

        if let Some(bucket) = buckets.get_mut(&port_id) {
            let port_stats = stats.entry(port_id).or_insert_with(QosStats::default);
            if bucket.consume(packet_bytes) {
                port_stats.packets_passed += 1;
                port_stats.bytes_passed += packet_bytes;
                true
            } else {
                port_stats.packets_throttled += 1;
                port_stats.bytes_throttled += packet_bytes;
                false
            }
        } else {
            // No policy → allow
            true
        }
    }

    /// Get QoS stats for a port.
    pub fn get_stats(&self, port_id: u32) -> Option<QosStats> {
        let stats = self.stats.lock().unwrap();
        stats.get(&port_id).cloned()
    }

    /// Get all policies.
    pub fn list_policies(&self) -> Vec<QosPolicy> {
        let policies = self.policies.lock().unwrap();
        policies.values().cloned().collect()
    }
}

impl Default for QosEnforcer {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_no_policy_allows_all() {
        let qos = QosEnforcer::new();
        assert!(qos.check_packet(1, 1500));
        assert!(qos.check_packet(1, 65535));
    }

    #[test]
    fn test_rate_limiting() {
        let qos = QosEnforcer::new();
        qos.set_policy(QosPolicy {
            policy_id: "p1".to_string(),
            port_id: 1,
            max_bps: 8_000, // 1000 bytes/sec
            max_pps: 0,
            burst_bytes: 2000, // 2KB burst
            traffic_class: TrafficClass::BestEffort,
        });

        // First 2KB should pass (burst capacity)
        assert!(qos.check_packet(1, 1000));
        assert!(qos.check_packet(1, 1000));
        // Next should be throttled (burst exhausted)
        assert!(!qos.check_packet(1, 1000));
    }

    #[test]
    fn test_stats_tracking() {
        let qos = QosEnforcer::new();
        qos.set_policy(QosPolicy {
            policy_id: "p1".to_string(),
            port_id: 1,
            max_bps: 8_000,
            max_pps: 0,
            burst_bytes: 1500,
            traffic_class: TrafficClass::LowLatency,
        });

        qos.check_packet(1, 1000); // pass
        qos.check_packet(1, 1000); // throttle

        let stats = qos.get_stats(1).unwrap();
        assert_eq!(stats.packets_passed, 1);
        assert_eq!(stats.packets_throttled, 1);
    }

    #[test]
    fn test_remove_policy() {
        let qos = QosEnforcer::new();
        qos.set_policy(QosPolicy {
            policy_id: "p1".to_string(),
            port_id: 1,
            max_bps: 8_000,
            max_pps: 0,
            burst_bytes: 100,
            traffic_class: TrafficClass::Bulk,
        });

        qos.remove_policy(1);
        // After removal, should allow all
        assert!(qos.check_packet(1, 65535));
    }
}
