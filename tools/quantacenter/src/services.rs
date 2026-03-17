// ===========================================================================
// QuantaCenter Service Registry
// File: tools/quantacenter/src/services.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
//
// Tracks background service JoinHandles so the health endpoint can detect
// panicked/stopped services and report degraded status.
// ===========================================================================

use std::collections::HashMap;
use std::sync::Mutex;
use tokio::task::JoinHandle;

/// Registry of named background services and their JoinHandles.
pub struct ServiceRegistry {
    handles: Mutex<HashMap<String, JoinHandle<()>>>,
}

impl ServiceRegistry {
    pub fn new() -> Self {
        ServiceRegistry {
            handles: Mutex::new(HashMap::new()),
        }
    }

    /// Register a background service by name.
    pub fn register(&self, name: &str, handle: JoinHandle<()>) {
        let mut map = self.handles.lock().unwrap();
        map.insert(name.to_string(), handle);
    }

    /// Check all registered services.
    /// Returns a map of service name → alive status.
    /// A service is "alive" if its JoinHandle has not yet finished.
    pub fn check_all(&self) -> HashMap<String, bool> {
        let map = self.handles.lock().unwrap();
        map.iter()
            .map(|(name, handle)| (name.clone(), !handle.is_finished()))
            .collect()
    }

    /// Returns true if ALL registered services are alive.
    pub fn all_healthy(&self) -> bool {
        let map = self.handles.lock().unwrap();
        map.values().all(|h| !h.is_finished())
    }

    /// Returns list of services that have stopped (panicked or exited).
    pub fn failed_services(&self) -> Vec<String> {
        let map = self.handles.lock().unwrap();
        map.iter()
            .filter(|(_, h)| h.is_finished())
            .map(|(name, _)| name.clone())
            .collect()
    }
}
