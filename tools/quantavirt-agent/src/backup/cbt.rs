// ===========================================================================
// QuantaVirt Host Agent — Changed Block Tracking (pure logic)
// File: tools/quantavirt-agent/src/backup/cbt.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// CBT state lives in the disk image itself, as QEMU persistent dirty bitmaps
// in the qcow2 file, so it survives agent restarts, VM restarts and host
// reboots without any agent-side database.
//
// Naming and generations
// ----------------------
// The bitmap currently recording guest writes is named `qv-cbt-<G>`. It
// holds every block written since checkpoint G-1 was taken, and the next
// checkpoint reports it as generation G. Taking a checkpoint (the
// `cbt/bitmap` endpoint) is one QMP transaction that disables `qv-cbt-<G>`,
// adds a new recording bitmap `qv-cbt-<G+1>` and (for a running VM) starts
// the point-in-time fleecing; `qv-cbt-<G>` is removed once the checkpoint is
// closed. So the bitmap rotates every time a checkpoint is taken, and no
// acknowledgement is needed: quantaprotect only takes an incremental when
// the bitmap's generation is exactly the chain's newest generation + 1
// (`plan_backup`), so if a backup fails after the checkpoint, the next one
// sees a skipped generation and takes a full backup instead of an
// incremental that would miss the blocks of the lost bitmap.
//
// When there is no usable bitmap (CBT never enabled, image restored from a
// file or internal snapshot, inconsistent bitmap after a QEMU crash, raw
// image converted to qcow2, ...) a new chain of generations starts at a
// *fresh* value: the current time in microseconds, and always above any
// generation still named in the image. Every generation ever issued from an
// older chain is below it (a chain advances by one per checkpoint, and a
// checkpoint takes far longer than a microsecond), so a fresh chain can
// never accidentally be "the next generation" of an existing backup chain.
// Its first checkpoint reports every block dirty, which forces a full.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Name prefix of the agent's persistent dirty bitmaps.
pub const BITMAP_PREFIX: &str = "qv-cbt-";

/// CBT block size (= QEMU dirty-bitmap granularity). 64 KiB is QEMU's
/// default qcow2 cluster size and quantaprotect's default block size.
pub const BLOCK_SIZE: u32 = 65536;

/// File in the VM directory that marks the image's CBT state as untrusted
/// (written before the disk content is rolled back by a restore).
pub const INVALID_MARKER: &str = "cbt-invalid";

pub fn bitmap_name(generation: u64) -> String {
    format!("{}{}", BITMAP_PREFIX, generation)
}

/// Generation of an agent bitmap name, `None` for any other bitmap. Only the
/// canonical decimal form is accepted (`qv-cbt-007` is not ours).
pub fn parse_bitmap_name(name: &str) -> Option<u64> {
    let digits = name.strip_prefix(BITMAP_PREFIX)?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let g: u64 = digits.parse().ok()?;
    (g.to_string() == digits).then_some(g)
}

/// One entry of QEMU's `dirty-bitmaps` (BlockDirtyInfo).
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq)]
pub struct BitmapInfo {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub count: u64,
    #[serde(default)]
    pub granularity: u32,
    #[serde(default)]
    pub recording: bool,
    #[serde(default)]
    pub busy: bool,
    #[serde(default)]
    pub persistent: bool,
    #[serde(default)]
    pub inconsistent: bool,
}

impl BitmapInfo {
    /// A bitmap that can be trusted to hold every write since its checkpoint.
    fn is_valid_tracker(&self) -> bool {
        self.persistent
            && self.recording
            && !self.inconsistent
            && !self.busy
            && self.granularity == BLOCK_SIZE
    }
}

/// What the next checkpoint reports.
#[derive(Debug, Clone, PartialEq)]
pub enum Baseline {
    /// `name` tracked every write since checkpoint `generation - 1`.
    Tracked { name: String, generation: u64 },
    /// Nothing trustworthy: report `generation` (fresh) with every block dirty.
    Untracked { generation: u64 },
}

impl Baseline {
    pub fn generation(&self) -> u64 {
        match self {
            Baseline::Tracked { generation, .. } | Baseline::Untracked { generation } => {
                *generation
            }
        }
    }
}

/// Bitmap changes for one checkpoint.
#[derive(Debug, Clone, PartialEq)]
pub struct RotationPlan {
    /// Stale agent bitmaps to remove before the transaction.
    pub remove_first: Vec<String>,
    pub baseline: Baseline,
    /// Bitmap to disable in the transaction (the tracked one).
    pub disable: Option<String>,
    /// New recording bitmap added in the transaction.
    pub add: String,
}

/// A generation that starts a new chain: the clock in microseconds, and
/// always above every generation still named in the image.
pub fn fresh_generation(existing: &[BitmapInfo], now_micros: u64) -> u64 {
    let highest = existing
        .iter()
        .filter_map(|b| parse_bitmap_name(&b.name))
        .max();
    match highest {
        Some(h) => now_micros.max(h.saturating_add(2)),
        None => now_micros.max(2),
    }
}

/// The single trustworthy recording bitmap, if there is exactly one.
fn current_tracker(bitmaps: &[BitmapInfo], invalidated: bool) -> Option<(&BitmapInfo, u64)> {
    if invalidated {
        return None;
    }
    let mut valid = bitmaps
        .iter()
        .filter_map(|b| parse_bitmap_name(&b.name).map(|g| (b, g)))
        .filter(|(b, _)| b.is_valid_tracker());
    let first = valid.next()?;
    // Two recording bitmaps of ours: we cannot tell which is right.
    if valid.next().is_some() {
        return None;
    }
    Some(first)
}

fn ours_except(bitmaps: &[BitmapInfo], keep: Option<&str>) -> Vec<String> {
    bitmaps
        .iter()
        .filter(|b| parse_bitmap_name(&b.name).is_some() && Some(b.name.as_str()) != keep)
        .map(|b| b.name.clone())
        .collect()
}

/// Plan the bitmap rotation of a checkpoint.
pub fn plan_rotation(bitmaps: &[BitmapInfo], invalidated: bool, now_micros: u64) -> RotationPlan {
    if let Some((b, g)) = current_tracker(bitmaps, invalidated) {
        if let Some(next) = g.checked_add(1) {
            return RotationPlan {
                remove_first: ours_except(bitmaps, Some(&b.name)),
                baseline: Baseline::Tracked {
                    name: b.name.clone(),
                    generation: g,
                },
                disable: Some(b.name.clone()),
                add: bitmap_name(next),
            };
        }
    }
    let fresh = fresh_generation(bitmaps, now_micros);
    RotationPlan {
        remove_first: ours_except(bitmaps, None),
        baseline: Baseline::Untracked { generation: fresh },
        disable: None,
        add: bitmap_name(fresh + 1),
    }
}

/// Bitmap changes when a VM starts: `None` if it already has a trustworthy
/// tracker, else (stale bitmaps to remove, bitmap to add).
pub fn plan_ensure(
    bitmaps: &[BitmapInfo],
    invalidated: bool,
    now_micros: u64,
) -> Option<(Vec<String>, String)> {
    if current_tracker(bitmaps, invalidated).is_some() {
        return None;
    }
    let fresh = fresh_generation(bitmaps, now_micros);
    Some((ours_except(bitmaps, None), bitmap_name(fresh)))
}

pub fn invalid_marker(vm_dir: &Path) -> PathBuf {
    vm_dir.join(INVALID_MARKER)
}

/// Mark the VM's CBT state untrusted. Call BEFORE rolling the disk content
/// back by any means the bitmaps cannot see (restoring an image file,
/// loading an internal snapshot): the next checkpoint then starts a fresh
/// generation chain, so no incremental is ever taken across the rollback.
pub fn mark_invalid(vm_dir: &Path) -> Result<(), String> {
    std::fs::write(invalid_marker(vm_dir), b"rolled back\n").map_err(|e| {
        format!(
            "cannot mark changed-block tracking invalid in {}: {}",
            vm_dir.display(),
            e
        )
    })
}

// ---------------------------------------------------------------------------
// Dirty block map, in quantaprotect's wire format
// ---------------------------------------------------------------------------

/// Dirty blocks of one disk. `to_bytes` is quantaprotect's
/// `BlockBitmap::to_bytes` layout: little-endian u64 words, block `i` is
/// bit `i % 64` of word `i / 64` (i.e. an LSB-first byte bitmap padded to a
/// multiple of 8 bytes).
#[derive(Debug, Clone, PartialEq)]
pub struct DirtyMap {
    pub block_size: u32,
    pub total_blocks: u64,
    words: Vec<u64>,
}

impl DirtyMap {
    pub fn new(disk_size: u64, block_size: u32) -> Self {
        let total_blocks = disk_size.div_ceil(block_size as u64);
        Self {
            block_size,
            total_blocks,
            words: vec![0; total_blocks.div_ceil(64) as usize],
        }
    }

    pub fn all_dirty(disk_size: u64, block_size: u32) -> Self {
        let mut m = Self::new(disk_size, block_size);
        m.mark_range(0, disk_size);
        m
    }

    /// Mark every block that overlaps `[offset, offset + len)`.
    pub fn mark_range(&mut self, offset: u64, len: u64) {
        if len == 0 || self.total_blocks == 0 {
            return;
        }
        let bs = self.block_size as u64;
        let first = offset / bs;
        if first >= self.total_blocks {
            return;
        }
        let last = (offset.saturating_add(len - 1) / bs).min(self.total_blocks - 1);
        let mut b = first;
        while b <= last {
            let (w, bit) = ((b / 64) as usize, b % 64);
            if bit == 0 && last - b >= 63 {
                self.words[w] = u64::MAX;
                b += 64;
            } else {
                self.words[w] |= 1u64 << bit;
                b += 1;
            }
        }
    }

    pub fn is_dirty(&self, block: u64) -> bool {
        block < self.total_blocks && (self.words[(block / 64) as usize] >> (block % 64)) & 1 == 1
    }

    pub fn dirty_count(&self) -> u64 {
        self.words.iter().map(|w| w.count_ones() as u64).sum()
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.words.iter().flat_map(|w| w.to_le_bytes()).collect()
    }
}

/// Standard (RFC 4648) base64 with padding.
pub fn base64_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (b[0] as u32) << 16 | (b[1] as u32) << 8 | b[2] as u32;
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Body of `GET .../cbt/bitmap`. The first five fields are QuantaCenter's
/// `CbtBitmapResponse`; the rest are informational.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CbtBitmapResponse {
    /// CBT generation the checkpoint was taken at.
    pub generation: u64,
    pub block_size: u32,
    pub total_blocks: u64,
    pub dirty_blocks: u64,
    /// `DirtyMap::to_bytes`, base64.
    pub bitmap_base64: String,
    /// Agent disk name the checkpoint belongs to (read it with
    /// `GET /api/v1/vms/{id}/disks/{disk}/read`).
    pub disk: String,
    /// Virtual size of the disk in bytes (= length of a whole-disk read).
    pub size_bytes: u64,
    /// False when the image had no trustworthy bitmap: every block is
    /// reported dirty and a new generation chain starts here.
    pub tracked: bool,
    /// The checkpoint is released if no read starts within this time.
    pub checkpoint_ttl_secs: u64,
}

impl CbtBitmapResponse {
    pub fn new(
        generation: u64,
        map: &DirtyMap,
        disk: &str,
        size_bytes: u64,
        tracked: bool,
        ttl_secs: u64,
    ) -> Self {
        Self {
            generation,
            block_size: map.block_size,
            total_blocks: map.total_blocks,
            dirty_blocks: map.dirty_count(),
            bitmap_base64: base64_encode(&map.to_bytes()),
            disk: disk.to_string(),
            size_bytes,
            tracked,
            checkpoint_ttl_secs: ttl_secs,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bm(name: &str, recording: bool) -> BitmapInfo {
        BitmapInfo {
            name: name.into(),
            granularity: BLOCK_SIZE,
            recording,
            persistent: true,
            ..Default::default()
        }
    }

    #[test]
    fn bitmap_names_round_trip_and_reject_foreign_names() {
        assert_eq!(bitmap_name(42), "qv-cbt-42");
        assert_eq!(parse_bitmap_name("qv-cbt-42"), Some(42));
        assert_eq!(parse_bitmap_name("qv-cbt-0"), Some(0));
        for bad in [
            "qv-cbt-",
            "qv-cbt-007",
            "qv-cbt-+1",
            "qv-cbt-1a",
            "qv-cbt--1",
            "backup-bitmap",
            "qv-cbt-99999999999999999999",
        ] {
            assert_eq!(parse_bitmap_name(bad), None, "{bad}");
        }
    }

    #[test]
    fn rotation_advances_a_valid_tracker_by_one() {
        let bitmaps = vec![bm("qv-cbt-7", true), bm("someone-elses", true)];
        let p = plan_rotation(&bitmaps, false, 1_000_000);
        assert_eq!(
            p.baseline,
            Baseline::Tracked {
                name: "qv-cbt-7".into(),
                generation: 7
            }
        );
        assert_eq!(p.disable.as_deref(), Some("qv-cbt-7"));
        assert_eq!(p.add, "qv-cbt-8");
        // Foreign bitmaps are never touched.
        assert!(p.remove_first.is_empty());
    }

    #[test]
    fn rotation_removes_leftovers_of_an_interrupted_checkpoint() {
        // Agent died between the transaction and closing the checkpoint:
        // the disabled old bitmap is stale, the new one keeps tracking.
        let bitmaps = vec![bm("qv-cbt-7", false), bm("qv-cbt-8", true)];
        let p = plan_rotation(&bitmaps, false, 1_000_000);
        assert_eq!(p.baseline.generation(), 8);
        assert_eq!(p.remove_first, vec!["qv-cbt-7".to_string()]);
        assert_eq!(p.add, "qv-cbt-9");
    }

    #[test]
    fn untrustworthy_state_starts_a_fresh_chain_above_everything() {
        let now = 1_700_000_000_000_000;
        // No bitmap at all.
        let p = plan_rotation(&[], false, now);
        assert_eq!(p.baseline, Baseline::Untracked { generation: now });
        assert_eq!(p.add, bitmap_name(now + 1));
        assert!(p.disable.is_none());

        // Inconsistent (QEMU crashed), wrong granularity, not persistent,
        // two recording trackers, or an explicit invalidation: all untrusted.
        let mut inconsistent = bm("qv-cbt-5", true);
        inconsistent.inconsistent = true;
        let mut coarse = bm("qv-cbt-5", true);
        coarse.granularity = BLOCK_SIZE * 2;
        let mut transient = bm("qv-cbt-5", true);
        transient.persistent = false;
        for case in [
            vec![inconsistent],
            vec![coarse],
            vec![transient],
            vec![bm("qv-cbt-5", true), bm("qv-cbt-6", true)],
        ] {
            let p = plan_rotation(&case, false, now);
            assert!(matches!(p.baseline, Baseline::Untracked { .. }), "{case:?}");
            assert_eq!(p.remove_first.len(), case.len());
        }
        let p = plan_rotation(&[bm("qv-cbt-5", true)], true, now);
        assert_eq!(p.baseline, Baseline::Untracked { generation: now });
        assert_eq!(p.remove_first, vec!["qv-cbt-5".to_string()]);

        // A clock behind the image's generations still moves forward.
        let p = plan_rotation(&[bm("qv-cbt-900", false)], false, 10);
        assert_eq!(p.baseline.generation(), 902);
    }

    #[test]
    fn fresh_generation_never_continues_an_existing_chain() {
        // The previous chain reached generation N; a fresh chain must not
        // produce N + 1, or a stale chain would accept it as an incremental.
        let existing = vec![bm("qv-cbt-1000", true)];
        let g = fresh_generation(&existing, 0);
        assert!(g > 1001, "{g}");
        assert!(
            fresh_generation(&[], 0) >= 2,
            "0 + 1 is a CBT-less full's successor"
        );
    }

    #[test]
    fn ensure_only_acts_without_a_tracker() {
        assert_eq!(plan_ensure(&[bm("qv-cbt-3", true)], false, 99), None);
        let (remove, add) = plan_ensure(&[bm("qv-cbt-3", false)], false, 99).unwrap();
        assert_eq!(remove, vec!["qv-cbt-3".to_string()]);
        assert_eq!(add, "qv-cbt-99");
        let (remove, add) = plan_ensure(&[bm("qv-cbt-3", true)], true, 99).unwrap();
        assert_eq!(remove, vec!["qv-cbt-3".to_string()]);
        assert_eq!(add, "qv-cbt-99");
    }

    #[test]
    fn dirty_map_marks_overlapping_blocks() {
        let bs = BLOCK_SIZE as u64;
        let mut m = DirtyMap::new(10 * bs + 1, BLOCK_SIZE);
        assert_eq!(m.total_blocks, 11);
        m.mark_range(bs - 1, 2); // straddles blocks 0 and 1
        m.mark_range(5 * bs, bs); // exactly block 5
        m.mark_range(10 * bs, 100 * bs); // clamps to the last block
        m.mark_range(50 * bs, bs); // past the end: ignored
        m.mark_range(3 * bs, 0); // empty: ignored
        let dirty: Vec<u64> = (0..m.total_blocks).filter(|b| m.is_dirty(*b)).collect();
        assert_eq!(dirty, vec![0, 1, 5, 10]);
        assert_eq!(m.dirty_count(), 4);
    }

    #[test]
    fn dirty_map_bytes_match_quantaprotect_layout() {
        let bs = BLOCK_SIZE as u64;
        let mut m = DirtyMap::new(130 * bs, BLOCK_SIZE);
        m.mark_range(0, 1);
        m.mark_range(9 * bs, 1);
        m.mark_range(64 * bs, 1);
        m.mark_range(129 * bs, 1);
        let bytes = m.to_bytes();
        // ceil(130 / 64) = 3 words.
        assert_eq!(bytes.len(), 24);
        assert_eq!(bytes[0], 0b0000_0001); // block 0
        assert_eq!(bytes[1], 0b0000_0010); // block 9
        assert_eq!(bytes[8], 0b0000_0001); // block 64
        assert_eq!(bytes[16], 0b0000_0010); // block 129
                                            // Independent decoder mirroring quantaprotect's BlockBitmap::from_bytes.
        let decoded: Vec<u64> = (0..130u64)
            .filter(|b| {
                let w = u64::from_le_bytes(bytes[(b / 64) as usize * 8..][..8].try_into().unwrap());
                (w >> (b % 64)) & 1 == 1
            })
            .collect();
        assert_eq!(decoded, vec![0, 9, 64, 129]);
    }

    #[test]
    fn all_dirty_covers_whole_words_and_partial_tail() {
        let bs = BLOCK_SIZE as u64;
        for blocks in [0u64, 1, 63, 64, 65, 200] {
            let m = DirtyMap::all_dirty(blocks * bs, BLOCK_SIZE);
            assert_eq!(m.dirty_count(), blocks, "{blocks}");
        }
        // Disk size not a multiple of the block size: the tail block counts.
        assert_eq!(DirtyMap::all_dirty(bs + 1, BLOCK_SIZE).dirty_count(), 2);
    }

    #[test]
    fn base64_matches_rfc4648_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64_encode(&[0xff, 0xff, 0x00]), "//8A");
    }

    #[test]
    fn response_carries_quantacenter_fields() {
        let mut m = DirtyMap::new(4 * BLOCK_SIZE as u64, BLOCK_SIZE);
        m.mark_range(0, 1);
        let r = CbtBitmapResponse::new(9, &m, "disk0", 4 * BLOCK_SIZE as u64, true, 600);
        let v = serde_json::to_value(&r).unwrap();
        assert_eq!(v["generation"], 9);
        assert_eq!(v["block_size"], BLOCK_SIZE);
        assert_eq!(v["total_blocks"], 4);
        assert_eq!(v["dirty_blocks"], 1);
        assert_eq!(v["bitmap_base64"], "AQAAAAAAAAA=");
    }

    #[test]
    fn invalid_marker_is_written_in_the_vm_dir() {
        let dir = std::env::temp_dir().join(format!("qv-cbt-marker-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        mark_invalid(&dir).unwrap();
        assert!(invalid_marker(&dir).exists());
        let _ = std::fs::remove_dir_all(&dir);
        assert!(mark_invalid(&dir.join("missing")).is_err());
    }
}
