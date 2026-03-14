// ===========================================================================
// QuantaVirt Host Agent — SAN Data Plane Module
// File: tools/quantavirt-agent/src/san/mod.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// Local storage daemon that serves blocks from host disks, replicates
// chunks to peer agents, and presents volumes via iSCSI/NVMe-oF targets
// to VMs. Responds to QuantaCenter SAN Controller directives.

pub mod block_store;
pub mod encryption;
pub mod erasure;
pub mod iscsi_target;
pub mod nvmeof_target;
pub mod replicator;

use serde::{Deserialize, Serialize};

/// Local SAN agent configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SanAgentConfig {
    /// Base directory for chunk storage (default: /var/lib/quantasan)
    pub data_dir: String,
    /// Chunk size in bytes (default: 4MB)
    pub chunk_size: usize,
    /// iSCSI target port (default: 3260)
    pub iscsi_port: u16,
    /// Maximum concurrent I/O operations
    pub max_io_depth: usize,
    /// Enable PQC at-rest encryption
    pub encryption_enabled: bool,
}

impl Default for SanAgentConfig {
    fn default() -> Self {
        Self {
            data_dir: "/var/lib/quantasan".to_string(),
            chunk_size: 4 * 1024 * 1024, // 4MB
            iscsi_port: 3260,
            max_io_depth: 64,
            encryption_enabled: true,
        }
    }
}

/// SAN agent status report sent to QuantaCenter.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SanAgentStatus {
    pub host_id: String,
    pub pools: Vec<LocalPoolInfo>,
    pub volumes_served: usize,
    pub total_capacity_bytes: u64,
    pub used_bytes: u64,
    pub iscsi_active: bool,
    pub replication_active: bool,
}

/// Local pool information for a single disk.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalPoolInfo {
    pub pool_id: String,
    pub disk_path: String,
    pub capacity_bytes: u64,
    pub used_bytes: u64,
    pub state: String,
}

/// SAN agent managing local storage resources.
pub struct SanAgent {
    config: SanAgentConfig,
    block_store: block_store::BlockStore,
}

impl SanAgent {
    /// Create a new SAN agent with the given configuration.
    pub fn new(config: SanAgentConfig) -> Self {
        let block_store = block_store::BlockStore::new(
            &config.data_dir,
            config.chunk_size,
        );
        Self {
            config,
            block_store,
        }
    }

    /// Get the block store for direct chunk operations.
    pub fn block_store(&self) -> &block_store::BlockStore {
        &self.block_store
    }

    /// Get the current agent status.
    pub fn status(&self, host_id: &str) -> SanAgentStatus {
        let info = self.block_store.info();
        SanAgentStatus {
            host_id: host_id.to_string(),
            pools: vec![],
            volumes_served: info.chunks_stored,
            total_capacity_bytes: info.total_capacity,
            used_bytes: info.used_bytes,
            iscsi_active: false,
            replication_active: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config() {
        let cfg = SanAgentConfig::default();
        assert_eq!(cfg.chunk_size, 4 * 1024 * 1024);
        assert_eq!(cfg.iscsi_port, 3260);
        assert!(cfg.encryption_enabled);
    }

    #[test]
    fn agent_creates_with_default_config() {
        let agent = SanAgent::new(SanAgentConfig {
            data_dir: "/tmp/quantasan-test".to_string(),
            ..SanAgentConfig::default()
        });
        let status = agent.status("test-host");
        assert_eq!(status.host_id, "test-host");
        assert!(!status.iscsi_active);
    }
}
