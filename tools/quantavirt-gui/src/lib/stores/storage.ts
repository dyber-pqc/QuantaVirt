// ===========================================================================
// QuantaVirt GUI — Storage Store (reactive state with API integration)
// File: tools/quantavirt-gui/src/lib/stores/storage.ts
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================

import { writable, derived } from 'svelte/store';
import { listDisks, createDisk, deleteDisk, attachDisk, detachDisk } from '$lib/api/client';
import type { DiskInfo } from '$lib/api/client';

// --- Stores ---

export const disks = writable<DiskInfo[]>([]);
export const diskLoading = writable<boolean>(false);
export const diskError = writable<string | null>(null);

// --- Derived Stores ---

export const totalStorageBytes = derived(disks, ($disks) =>
  $disks.reduce((sum, d) => sum + d.size_bytes, 0)
);

export const attachedDisks = derived(disks, ($disks) =>
  $disks.filter((d) => d.vm_id !== null)
);

export const availableDisks = derived(disks, ($disks) =>
  $disks.filter((d) => d.vm_id === null)
);

// --- Auto-refresh ---

let refreshInterval: ReturnType<typeof setInterval> | null = null;

export function startDiskRefresh(intervalMs = 15000): void {
  stopDiskRefresh();
  fetchDisks();
  refreshInterval = setInterval(fetchDisks, intervalMs);
}

export function stopDiskRefresh(): void {
  if (refreshInterval) {
    clearInterval(refreshInterval);
    refreshInterval = null;
  }
}

// --- API Actions ---

export async function fetchDisks(): Promise<void> {
  try {
    diskLoading.set(true);
    diskError.set(null);
    const result = await listDisks();
    if (Array.isArray(result)) {
      disks.set(result);
    } else if (result && 'data' in result) {
      disks.set((result as any).data);
    }
  } catch (err) {
    diskError.set(err instanceof Error ? err.message : 'Failed to fetch disks');
  } finally {
    diskLoading.set(false);
  }
}

export async function createDiskAction(name: string, sizeBytes: number, format = 'qcow2', hostId?: string): Promise<boolean> {
  try {
    diskError.set(null);
    await createDisk(name, sizeBytes, format, hostId);
    await fetchDisks();
    return true;
  } catch (err) {
    diskError.set(err instanceof Error ? err.message : 'Failed to create disk');
    return false;
  }
}

export async function deleteDiskAction(diskId: string): Promise<boolean> {
  try {
    diskError.set(null);
    await deleteDisk(diskId);
    disks.update(($disks) => $disks.filter((d) => d.id !== diskId));
    return true;
  } catch (err) {
    diskError.set(err instanceof Error ? err.message : 'Failed to delete disk');
    return false;
  }
}

export async function attachDiskAction(diskId: string, vmId: string): Promise<boolean> {
  try {
    diskError.set(null);
    await attachDisk(diskId, vmId);
    await fetchDisks();
    return true;
  } catch (err) {
    diskError.set(err instanceof Error ? err.message : 'Failed to attach disk');
    return false;
  }
}

export async function detachDiskAction(diskId: string): Promise<boolean> {
  try {
    diskError.set(null);
    await detachDisk(diskId);
    await fetchDisks();
    return true;
  } catch (err) {
    diskError.set(err instanceof Error ? err.message : 'Failed to detach disk');
    return false;
  }
}
