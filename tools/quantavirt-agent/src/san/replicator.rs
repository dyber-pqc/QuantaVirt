// ===========================================================================
// QuantaSAN Replication Engine
// File: tools/quantavirt-agent/src/san/replicator.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// Replicates chunks across host agents for data redundancy. Supports:
// - Synchronous replication (write completes after all replicas acknowledge)
// - Asynchronous replication (write completes after primary, async to replicas)
// - Rebuild: reconstruct missing replicas on surviving hosts
// - Write ordering via write-ahead journal

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Mutex;

/// Replication mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReplicationMode {
    /// Writes are acknowledged only after all replicas confirm
    Synchronous,
    /// Writes acknowledged after primary, replicas updated async
    Asynchronous,
}

/// State of a replication task.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReplicationState {
    /// Ready for replication
    Idle,
    /// Currently syncing chunks
    Syncing,
    /// All replicas up to date
    InSync,
    /// One or more replicas behind
    Degraded,
    /// Rebuilding from remaining replicas
    Rebuilding,
    /// Replication failed
    Failed,
}

/// A single chunk replication task.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplicationTask {
    pub task_id: String,
    pub volume_id: String,
    pub chunk_idx: u64,
    pub src_host: String,
    pub dst_host: String,
    pub state: ReplicationState,
    pub bytes_synced: u64,
    pub total_bytes: u64,
    pub error: Option<String>,
}

/// Write journal entry for ordering guarantees.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JournalEntry {
    pub sequence: u64,
    pub volume_id: String,
    pub chunk_idx: u64,
    pub offset: u64,
    pub length: u64,
    pub timestamp: String,
    pub committed: bool,
}

/// Replication engine managing chunk synchronization.
pub struct Replicator {
    mode: ReplicationMode,
    /// Active replication tasks
    tasks: Mutex<HashMap<String, ReplicationTask>>,
    /// Write-ahead journal
    journal: Mutex<Vec<JournalEntry>>,
    /// Journal sequence counter
    sequence: Mutex<u64>,
}

impl Replicator {
    /// Create a new replicator with the given mode.
    pub fn new(mode: ReplicationMode) -> Self {
        Self {
            mode,
            tasks: Mutex::new(HashMap::new()),
            journal: Mutex::new(Vec::new()),
            sequence: Mutex::new(0),
        }
    }

    /// Get the replication mode.
    pub fn mode(&self) -> ReplicationMode {
        self.mode
    }

    /// Queue a chunk for replication to a target host.
    pub fn queue_replication(
        &self,
        volume_id: &str,
        chunk_idx: u64,
        src_host: &str,
        dst_host: &str,
        chunk_size: u64,
    ) -> String {
        let task_id = format!("{}_{}_{}", volume_id, chunk_idx, dst_host);
        let task = ReplicationTask {
            task_id: task_id.clone(),
            volume_id: volume_id.to_string(),
            chunk_idx,
            src_host: src_host.to_string(),
            dst_host: dst_host.to_string(),
            state: ReplicationState::Idle,
            bytes_synced: 0,
            total_bytes: chunk_size,
            error: None,
        };

        let mut tasks = self.tasks.lock().unwrap();
        tasks.insert(task_id.clone(), task);
        task_id
    }

    /// Start syncing a queued replication task.
    pub fn start_sync(&self, task_id: &str) -> Result<(), String> {
        let mut tasks = self.tasks.lock().unwrap();
        let task = tasks
            .get_mut(task_id)
            .ok_or_else(|| format!("Task '{}' not found", task_id))?;

        if task.state != ReplicationState::Idle {
            return Err(format!(
                "Task '{}' is not idle (state: {:?})",
                task_id, task.state
            ));
        }

        task.state = ReplicationState::Syncing;
        tracing::info!(
            "Starting replication: {} chunk {} → {}",
            task.volume_id,
            task.chunk_idx,
            task.dst_host
        );
        Ok(())
    }

    /// Report progress on a replication task.
    pub fn update_progress(&self, task_id: &str, bytes_synced: u64) -> Result<(), String> {
        let mut tasks = self.tasks.lock().unwrap();
        let task = tasks
            .get_mut(task_id)
            .ok_or_else(|| format!("Task '{}' not found", task_id))?;

        task.bytes_synced = bytes_synced;
        if bytes_synced >= task.total_bytes {
            task.state = ReplicationState::InSync;
            tracing::info!(
                "Replication complete: {} chunk {} → {}",
                task.volume_id,
                task.chunk_idx,
                task.dst_host
            );
        }
        Ok(())
    }

    /// Mark a replication task as failed.
    pub fn mark_failed(&self, task_id: &str, error: &str) -> Result<(), String> {
        let mut tasks = self.tasks.lock().unwrap();
        let task = tasks
            .get_mut(task_id)
            .ok_or_else(|| format!("Task '{}' not found", task_id))?;

        task.state = ReplicationState::Failed;
        task.error = Some(error.to_string());
        tracing::error!(
            "Replication failed: {} chunk {} → {}: {}",
            task.volume_id,
            task.chunk_idx,
            task.dst_host,
            error
        );
        Ok(())
    }

    /// List all active replication tasks.
    pub fn list_tasks(&self) -> Vec<ReplicationTask> {
        let tasks = self.tasks.lock().unwrap();
        tasks.values().cloned().collect()
    }

    /// Get a specific task's status.
    pub fn get_task(&self, task_id: &str) -> Option<ReplicationTask> {
        let tasks = self.tasks.lock().unwrap();
        tasks.get(task_id).cloned()
    }

    /// Remove completed or failed tasks.
    pub fn cleanup_tasks(&self) -> usize {
        let mut tasks = self.tasks.lock().unwrap();
        let before = tasks.len();
        tasks.retain(|_, t| {
            t.state != ReplicationState::InSync && t.state != ReplicationState::Failed
        });
        before - tasks.len()
    }

    /// Write a journal entry for write ordering.
    pub fn journal_write(&self, volume_id: &str, chunk_idx: u64, offset: u64, length: u64) -> u64 {
        let mut seq = self.sequence.lock().unwrap();
        *seq += 1;
        let sequence = *seq;
        drop(seq);

        let entry = JournalEntry {
            sequence,
            volume_id: volume_id.to_string(),
            chunk_idx,
            offset,
            length,
            timestamp: chrono::Utc::now().to_rfc3339(),
            committed: false,
        };

        let mut journal = self.journal.lock().unwrap();
        journal.push(entry);
        sequence
    }

    /// Mark a journal entry as committed (write completed).
    pub fn journal_commit(&self, sequence: u64) {
        let mut journal = self.journal.lock().unwrap();
        if let Some(entry) = journal.iter_mut().find(|e| e.sequence == sequence) {
            entry.committed = true;
        }
    }

    /// Get uncommitted journal entries (for recovery after crash).
    pub fn uncommitted_entries(&self) -> Vec<JournalEntry> {
        let journal = self.journal.lock().unwrap();
        journal.iter().filter(|e| !e.committed).cloned().collect()
    }

    /// Trim committed entries from the journal.
    pub fn journal_trim(&self) -> usize {
        let mut journal = self.journal.lock().unwrap();
        let before = journal.len();
        journal.retain(|e| !e.committed);
        before - journal.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_queue_and_start_sync() {
        let repl = Replicator::new(ReplicationMode::Synchronous);
        let task_id = repl.queue_replication("vol-01", 0, "host-1", "host-2", 4_000_000);

        let task = repl.get_task(&task_id).unwrap();
        assert_eq!(task.state, ReplicationState::Idle);

        repl.start_sync(&task_id).unwrap();
        let task = repl.get_task(&task_id).unwrap();
        assert_eq!(task.state, ReplicationState::Syncing);
    }

    #[test]
    fn test_replication_progress_completion() {
        let repl = Replicator::new(ReplicationMode::Asynchronous);
        let task_id = repl.queue_replication("vol-01", 0, "host-1", "host-2", 1000);
        repl.start_sync(&task_id).unwrap();

        repl.update_progress(&task_id, 500).unwrap();
        assert_eq!(
            repl.get_task(&task_id).unwrap().state,
            ReplicationState::Syncing
        );

        repl.update_progress(&task_id, 1000).unwrap();
        assert_eq!(
            repl.get_task(&task_id).unwrap().state,
            ReplicationState::InSync
        );
    }

    #[test]
    fn test_replication_failure() {
        let repl = Replicator::new(ReplicationMode::Synchronous);
        let task_id = repl.queue_replication("vol-01", 0, "host-1", "host-2", 1000);
        repl.start_sync(&task_id).unwrap();

        repl.mark_failed(&task_id, "connection refused").unwrap();
        let task = repl.get_task(&task_id).unwrap();
        assert_eq!(task.state, ReplicationState::Failed);
        assert!(task.error.unwrap().contains("connection refused"));
    }

    #[test]
    fn test_cleanup_tasks() {
        let repl = Replicator::new(ReplicationMode::Asynchronous);

        // Complete one task
        let t1 = repl.queue_replication("vol-01", 0, "h1", "h2", 100);
        repl.start_sync(&t1).unwrap();
        repl.update_progress(&t1, 100).unwrap();

        // Leave another idle
        let _t2 = repl.queue_replication("vol-01", 1, "h1", "h2", 100);

        let cleaned = repl.cleanup_tasks();
        assert_eq!(cleaned, 1);
        assert_eq!(repl.list_tasks().len(), 1);
    }

    #[test]
    fn test_journal_write_commit() {
        let repl = Replicator::new(ReplicationMode::Synchronous);

        let seq1 = repl.journal_write("vol-01", 0, 0, 4096);
        let seq2 = repl.journal_write("vol-01", 0, 4096, 4096);

        assert_eq!(repl.uncommitted_entries().len(), 2);

        repl.journal_commit(seq1);
        assert_eq!(repl.uncommitted_entries().len(), 1);

        repl.journal_commit(seq2);
        assert_eq!(repl.uncommitted_entries().len(), 0);

        let trimmed = repl.journal_trim();
        assert_eq!(trimmed, 2);
    }
}
