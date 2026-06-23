// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// Copyright (c) 2024 Dyber, Inc.
//
// QuantaProtect — PQC-encrypted backup and restore engine for QuantaVirt.
//
// Two tracks:
//   Track A (VADP-like): CBT bitmap management, snapshot coordination,
//     block-level disk reads — consumed by third-party tools (Veeam, Zerto).
//   Track B (native): Full/incremental backup to S3 or local targets with
//     ML-KEM key exchange + AES-256-GCM encryption, LZ4 compression,
//     manifest chain, and retention policies.

pub mod cbt;
pub mod crypto;
pub mod engine;
pub mod manifest;
pub mod schedule;
pub mod target;
