// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// Copyright (c) 2024 Dyber, Inc.
//
// Rust-side block dirty bitmap. Mirrors the C block_dirty_bitmap_t
// for use in the management layer and backup engine.

use serde::{Deserialize, Serialize};

const BITS_PER_WORD: u64 = 64;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockBitmap {
    bits: Vec<u64>,
    pub num_blocks: u64,
    pub block_size: u32,
    pub generation: u64,
}

impl BlockBitmap {
    pub fn new(disk_size: u64, block_size: u32) -> Self {
        let num_blocks = (disk_size + block_size as u64 - 1) / block_size as u64;
        let num_words = (num_blocks + BITS_PER_WORD - 1) / BITS_PER_WORD;
        Self {
            bits: vec![0u64; num_words as usize],
            num_blocks,
            block_size,
            generation: 0,
        }
    }

    pub fn from_bytes(data: &[u8], num_blocks: u64, block_size: u32, generation: u64) -> Self {
        let num_words = (num_blocks + BITS_PER_WORD - 1) / BITS_PER_WORD;
        let mut bits = vec![0u64; num_words as usize];
        for (i, chunk) in data.chunks(8).enumerate() {
            if i >= bits.len() {
                break;
            }
            let mut word = [0u8; 8];
            let copy_len = chunk.len().min(8);
            word[..copy_len].copy_from_slice(&chunk[..copy_len]);
            bits[i] = u64::from_le_bytes(word);
        }
        Self {
            bits,
            num_blocks,
            block_size,
            generation,
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.bits.len() * 8);
        for word in &self.bits {
            out.extend_from_slice(&word.to_le_bytes());
        }
        out
    }

    pub fn set(&mut self, block: u64) {
        if block >= self.num_blocks {
            return;
        }
        let word = (block / BITS_PER_WORD) as usize;
        let bit = block % BITS_PER_WORD;
        self.bits[word] |= 1u64 << bit;
    }

    pub fn test(&self, block: u64) -> bool {
        if block >= self.num_blocks {
            return false;
        }
        let word = (block / BITS_PER_WORD) as usize;
        let bit = block % BITS_PER_WORD;
        (self.bits[word] >> bit) & 1 == 1
    }

    pub fn dirty_count(&self) -> u64 {
        self.bits.iter().map(|w| w.count_ones() as u64).sum()
    }

    pub fn dirty_block_iter(&self) -> DirtyBlockIter<'_> {
        DirtyBlockIter {
            bitmap: self,
            current_block: 0,
        }
    }

    pub fn clear(&mut self) {
        self.bits.fill(0);
    }
}

pub struct DirtyBlockIter<'a> {
    bitmap: &'a BlockBitmap,
    current_block: u64,
}

impl Iterator for DirtyBlockIter<'_> {
    type Item = u64;

    fn next(&mut self) -> Option<u64> {
        while self.current_block < self.bitmap.num_blocks {
            let block = self.current_block;
            self.current_block += 1;
            if self.bitmap.test(block) {
                return Some(block);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_new_bitmap() {
        let bm = BlockBitmap::new(1024 * 1024, 4096);
        assert_eq!(bm.num_blocks, 256);
        assert_eq!(bm.dirty_count(), 0);
    }

    #[test]
    fn test_set_and_test() {
        let mut bm = BlockBitmap::new(1024 * 1024, 4096);
        bm.set(0);
        bm.set(42);
        bm.set(255);
        assert!(bm.test(0));
        assert!(bm.test(42));
        assert!(bm.test(255));
        assert!(!bm.test(1));
        assert_eq!(bm.dirty_count(), 3);
    }

    #[test]
    fn test_round_trip() {
        let mut bm = BlockBitmap::new(1024 * 1024, 4096);
        bm.set(10);
        bm.set(100);
        bm.generation = 5;

        let bytes = bm.to_bytes();
        let bm2 = BlockBitmap::from_bytes(&bytes, bm.num_blocks, bm.block_size, bm.generation);
        assert!(bm2.test(10));
        assert!(bm2.test(100));
        assert!(!bm2.test(11));
        assert_eq!(bm2.dirty_count(), 2);
        assert_eq!(bm2.generation, 5);
    }

    #[test]
    fn test_dirty_iter() {
        let mut bm = BlockBitmap::new(1024 * 1024, 4096);
        bm.set(5);
        bm.set(10);
        bm.set(200);

        let dirty: Vec<u64> = bm.dirty_block_iter().collect();
        assert_eq!(dirty, vec![5, 10, 200]);
    }
}
