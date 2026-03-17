// ===========================================================================
// QuantaSAN Block Store — Chunked Local Storage
// File: tools/quantavirt-agent/src/san/block_store.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// Manages chunked block storage on local disks. Volumes are split into
// fixed-size chunks (default 4MB) stored as individual files. The block
// store handles:
// - Chunk allocation and deallocation
// - Read/write I/O to chunks at arbitrary offsets
// - Chunk integrity via CRC32 checksums
// - Local storage inventory tracking

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;

/// Default chunk size: 4 MB
pub const DEFAULT_CHUNK_SIZE: usize = 4 * 1024 * 1024;

/// Maximum chunks per volume (4TB with 4MB chunks)
pub const MAX_CHUNKS_PER_VOLUME: usize = 1_048_576;

/// Chunk identifier: (volume_id, chunk_index)
#[derive(Debug, Clone, Hash, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkId {
    pub volume_id: String,
    pub chunk_idx: u64,
}

impl ChunkId {
    pub fn new(volume_id: &str, chunk_idx: u64) -> Self {
        Self {
            volume_id: volume_id.to_string(),
            chunk_idx,
        }
    }

    /// Generate the filename for this chunk.
    pub fn filename(&self) -> String {
        format!("{}_{:08}.blk", self.volume_id, self.chunk_idx)
    }
}

/// Chunk metadata tracked in memory.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChunkMeta {
    pub id: ChunkId,
    pub size_bytes: u64,
    pub checksum: u32,
    pub state: ChunkState,
    pub disk_path: PathBuf,
}

/// State of a locally-stored chunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChunkState {
    /// Chunk is allocated but not yet written
    Allocated,
    /// Chunk has valid data
    Active,
    /// Chunk is being synced to/from a peer
    Syncing,
    /// Chunk is marked for deletion
    Tombstone,
}

/// Storage info summary.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockStoreInfo {
    pub data_dir: String,
    pub chunk_size: usize,
    pub chunks_stored: usize,
    pub total_capacity: u64,
    pub used_bytes: u64,
}

/// Block store managing local chunks on disk.
pub struct BlockStore {
    data_dir: PathBuf,
    chunk_size: usize,
    /// In-memory chunk registry (would be backed by SQLite in production)
    chunks: Mutex<HashMap<ChunkId, ChunkMeta>>,
}

impl BlockStore {
    /// Create a new block store at the given directory.
    pub fn new(data_dir: &str, chunk_size: usize) -> Self {
        Self {
            data_dir: PathBuf::from(data_dir),
            chunk_size,
            chunks: Mutex::new(HashMap::new()),
        }
    }

    /// Get info about the block store.
    pub fn info(&self) -> BlockStoreInfo {
        let chunks = self.chunks.lock().unwrap();
        let used: u64 = chunks.values().map(|c| c.size_bytes).sum();
        BlockStoreInfo {
            data_dir: self.data_dir.display().to_string(),
            chunk_size: self.chunk_size,
            chunks_stored: chunks.len(),
            total_capacity: 0, // Would query disk capacity in production
            used_bytes: used,
        }
    }

    /// Allocate a new chunk for a volume.
    pub fn allocate_chunk(&self, volume_id: &str, chunk_idx: u64) -> Result<ChunkMeta, String> {
        let id = ChunkId::new(volume_id, chunk_idx);
        let mut chunks = self.chunks.lock().unwrap();

        if chunks.contains_key(&id) {
            return Err(format!("Chunk {} already exists", id.filename()));
        }

        let chunk_path = self.chunk_path(&id);
        let meta = ChunkMeta {
            id: id.clone(),
            size_bytes: 0,
            checksum: 0,
            state: ChunkState::Allocated,
            disk_path: chunk_path,
        };

        chunks.insert(id, meta.clone());
        Ok(meta)
    }

    /// Write data to a chunk at the given offset.
    pub fn write_chunk(
        &self,
        volume_id: &str,
        chunk_idx: u64,
        offset: usize,
        data: &[u8],
    ) -> Result<usize, String> {
        let id = ChunkId::new(volume_id, chunk_idx);
        let mut chunks = self.chunks.lock().unwrap();

        let meta = chunks
            .get_mut(&id)
            .ok_or_else(|| format!("Chunk {} not found", id.filename()))?;

        if offset + data.len() > self.chunk_size {
            return Err(format!(
                "Write exceeds chunk size: offset {} + len {} > {}",
                offset,
                data.len(),
                self.chunk_size
            ));
        }

        // In production: write to disk file at offset
        // For now: update metadata
        let new_end = (offset + data.len()) as u64;
        if new_end > meta.size_bytes {
            meta.size_bytes = new_end;
        }
        meta.checksum = crc32_simple(data);
        meta.state = ChunkState::Active;

        Ok(data.len())
    }

    /// Read data from a chunk at the given offset.
    pub fn read_chunk(
        &self,
        volume_id: &str,
        chunk_idx: u64,
        offset: usize,
        length: usize,
    ) -> Result<Vec<u8>, String> {
        let id = ChunkId::new(volume_id, chunk_idx);
        let chunks = self.chunks.lock().unwrap();

        let meta = chunks
            .get(&id)
            .ok_or_else(|| format!("Chunk {} not found", id.filename()))?;

        if meta.state != ChunkState::Active {
            return Err(format!(
                "Chunk {} is not active (state: {:?})",
                id.filename(),
                meta.state
            ));
        }

        if offset + length > self.chunk_size {
            return Err("Read exceeds chunk boundary".to_string());
        }

        // In production: read from disk file at offset
        // For now: return zeroed data
        Ok(vec![0u8; length])
    }

    /// Delete a chunk.
    pub fn delete_chunk(&self, volume_id: &str, chunk_idx: u64) -> Result<(), String> {
        let id = ChunkId::new(volume_id, chunk_idx);
        let mut chunks = self.chunks.lock().unwrap();

        if chunks.remove(&id).is_some() {
            // In production: delete the file from disk
            Ok(())
        } else {
            Err(format!("Chunk {} not found", id.filename()))
        }
    }

    /// List all chunks for a volume.
    pub fn list_volume_chunks(&self, volume_id: &str) -> Vec<ChunkMeta> {
        let chunks = self.chunks.lock().unwrap();
        chunks
            .values()
            .filter(|c| c.id.volume_id == volume_id)
            .cloned()
            .collect()
    }

    /// Mark a chunk as syncing (being replicated).
    pub fn set_chunk_syncing(&self, volume_id: &str, chunk_idx: u64) -> Result<(), String> {
        let id = ChunkId::new(volume_id, chunk_idx);
        let mut chunks = self.chunks.lock().unwrap();

        let meta = chunks
            .get_mut(&id)
            .ok_or_else(|| format!("Chunk {} not found", id.filename()))?;
        meta.state = ChunkState::Syncing;
        Ok(())
    }

    /// Get the file path for a chunk.
    fn chunk_path(&self, id: &ChunkId) -> PathBuf {
        self.data_dir.join("chunks").join(id.filename())
    }
}

/// Simple CRC32 checksum (Castagnoli polynomial).
fn crc32_simple(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFFFFFF;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0x82F63B78;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_chunk_id_filename() {
        let id = ChunkId::new("vol-abc", 42);
        assert_eq!(id.filename(), "vol-abc_00000042.blk");
    }

    #[test]
    fn test_allocate_and_write() {
        let store = BlockStore::new("/tmp/test-san", DEFAULT_CHUNK_SIZE);

        // Allocate
        let meta = store.allocate_chunk("vol-01", 0).unwrap();
        assert_eq!(meta.state, ChunkState::Allocated);
        assert_eq!(meta.size_bytes, 0);

        // Write
        let data = b"hello SAN world";
        let written = store.write_chunk("vol-01", 0, 0, data).unwrap();
        assert_eq!(written, data.len());

        // Verify metadata updated
        let chunks = store.list_volume_chunks("vol-01");
        assert_eq!(chunks.len(), 1);
        assert_eq!(chunks[0].state, ChunkState::Active);
        assert_eq!(chunks[0].size_bytes, data.len() as u64);
    }

    #[test]
    fn test_write_exceeds_chunk_size() {
        let store = BlockStore::new("/tmp/test-san", 1024); // 1KB chunks
        store.allocate_chunk("vol-01", 0).unwrap();

        let big_data = vec![0u8; 2048]; // 2KB > 1KB chunk
        let result = store.write_chunk("vol-01", 0, 0, &big_data);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("exceeds chunk size"));
    }

    #[test]
    fn test_duplicate_allocate_fails() {
        let store = BlockStore::new("/tmp/test-san", DEFAULT_CHUNK_SIZE);
        store.allocate_chunk("vol-01", 0).unwrap();
        let result = store.allocate_chunk("vol-01", 0);
        assert!(result.is_err());
    }

    #[test]
    fn test_delete_chunk() {
        let store = BlockStore::new("/tmp/test-san", DEFAULT_CHUNK_SIZE);
        store.allocate_chunk("vol-01", 0).unwrap();
        store.delete_chunk("vol-01", 0).unwrap();
        assert!(store.list_volume_chunks("vol-01").is_empty());
    }

    #[test]
    fn test_read_unwritten_chunk_fails() {
        let store = BlockStore::new("/tmp/test-san", DEFAULT_CHUNK_SIZE);
        store.allocate_chunk("vol-01", 0).unwrap();
        // Chunk is Allocated, not Active — read should fail
        let result = store.read_chunk("vol-01", 0, 0, 512);
        assert!(result.is_err());
    }

    #[test]
    fn test_crc32() {
        let data = b"QuantaSAN";
        let crc = crc32_simple(data);
        // Same data should produce same checksum
        assert_eq!(crc, crc32_simple(data));
        // Different data should produce different checksum
        assert_ne!(crc, crc32_simple(b"QuantaNet"));
    }

    #[test]
    fn test_block_store_info() {
        let store = BlockStore::new("/tmp/test-san", DEFAULT_CHUNK_SIZE);
        store.allocate_chunk("vol-01", 0).unwrap();
        store.write_chunk("vol-01", 0, 0, &[0u8; 1024]).unwrap();

        let info = store.info();
        assert_eq!(info.chunks_stored, 1);
        assert_eq!(info.used_bytes, 1024);
    }
}
