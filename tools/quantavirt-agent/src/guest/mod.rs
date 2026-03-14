// ===========================================================================
// QuantaVirt Host Agent — Guest Agent Bridge Module
// File: tools/quantavirt-agent/src/guest/mod.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// This module manages per-VM guest agent connections via VirtIO console
// ports. It provides:
// - A registry of connected guest agents and their status
// - A bridge that routes commands to the correct VM's guest agent
// - HTTP API endpoints for guest operations (info, shutdown, exec, etc.)

pub mod api;
pub mod bridge;
pub mod registry;
