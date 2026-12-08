// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// Copyright (c) 2024 Dyber, Inc.
//
// Backup chain management: full → inc → inc → ...
// To restore, walk the chain from the target incremental back to the
// nearest full backup, applying each layer's dirty blocks in order.

use super::{BackupType, Manifest};
use anyhow::{bail, Result};
use uuid::Uuid;

#[derive(Debug)]
pub struct BackupChain {
    pub manifests: Vec<Manifest>,
}

impl Default for BackupChain {
    fn default() -> Self {
        Self::new()
    }
}

impl BackupChain {
    pub fn new() -> Self {
        Self {
            manifests: Vec::new(),
        }
    }

    pub fn add(&mut self, manifest: Manifest) {
        self.manifests.push(manifest);
    }

    pub fn latest_full(&self) -> Option<&Manifest> {
        self.manifests
            .iter()
            .rev()
            .find(|m| m.backup_type == BackupType::Full)
    }

    pub fn chain_for_restore(&self, target_id: Uuid) -> Result<Vec<&Manifest>> {
        let mut chain = Vec::new();
        let mut current_id = Some(target_id);

        while let Some(id) = current_id {
            let manifest = self
                .manifests
                .iter()
                .find(|m| m.backup_id == id)
                .ok_or_else(|| anyhow::anyhow!("backup {} not found in chain", id))?;

            chain.push(manifest);

            if manifest.backup_type == BackupType::Full {
                break;
            }

            current_id = manifest.parent_id;
        }

        if chain.is_empty() {
            bail!("empty restore chain");
        }

        if chain.last().map(|m| m.backup_type) != Some(BackupType::Full) {
            bail!("restore chain does not end at a full backup");
        }

        chain.reverse();
        Ok(chain)
    }

    pub fn needs_full(&self, max_incrementals: usize) -> bool {
        let incrementals_since_full = self
            .manifests
            .iter()
            .rev()
            .take_while(|m| m.backup_type == BackupType::Incremental)
            .count();

        incrementals_since_full >= max_incrementals || self.latest_full().is_none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_chain_for_restore() {
        let mut chain = BackupChain::new();

        let full = Manifest::new_full("vm-1", "test-vm", 1024 * 1024 * 1024, 65536);
        let full_id = full.backup_id;

        let inc1 = Manifest::new_incremental("vm-1", "test-vm", &full, 1, 100);
        let inc1_id = inc1.backup_id;

        let inc2 = Manifest::new_incremental("vm-1", "test-vm", &inc1, 2, 50);
        let inc2_id = inc2.backup_id;

        chain.add(full);
        chain.add(inc1);
        chain.add(inc2);

        let restore = chain.chain_for_restore(inc2_id).unwrap();
        assert_eq!(restore.len(), 3);
        assert_eq!(restore[0].backup_id, full_id);
        assert_eq!(restore[1].backup_id, inc1_id);
        assert_eq!(restore[2].backup_id, inc2_id);

        let restore_full = chain.chain_for_restore(full_id).unwrap();
        assert_eq!(restore_full.len(), 1);
    }

    #[test]
    fn test_needs_full() {
        let mut chain = BackupChain::new();
        assert!(chain.needs_full(3));

        let full = Manifest::new_full("vm-1", "test-vm", 1024 * 1024 * 1024, 65536);
        chain.add(full.clone());
        assert!(!chain.needs_full(3));

        for i in 1..=3 {
            let prev = chain.manifests.last().unwrap();
            let inc = Manifest::new_incremental("vm-1", "test-vm", prev, i, 10);
            chain.add(inc);
        }
        assert!(chain.needs_full(3));
    }
}
