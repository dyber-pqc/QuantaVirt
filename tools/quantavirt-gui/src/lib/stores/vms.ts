// ===========================================================================
// QuantaVirt GUI — VM Store (reactive state with API integration)
// File: tools/quantavirt-gui/src/lib/stores/vms.ts
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================

import { writable, derived, get } from 'svelte/store';
import { listVms, createVm, deleteVm, startVm, stopVm } from '$lib/api/client';
import type { VmInfo, HostInfo } from '$lib/api/client';

// --- Stores ---

export const vms = writable<VmInfo[]>([]);
export const hosts = writable<HostInfo[]>([]);
export const selectedVm = writable<VmInfo | null>(null);
export const vmLoading = writable<boolean>(false);
export const vmError = writable<string | null>(null);

// --- Derived Stores ---

export const runningVms = derived(vms, ($vms) =>
  $vms.filter((vm) => vm.state === 'running')
);

export const vmCount = derived(vms, ($vms) => $vms.length);

export const vmsByHost = derived(vms, ($vms) => {
  const map = new Map<string, VmInfo[]>();
  for (const vm of $vms) {
    const hostId = vm.host_id || 'unassigned';
    if (!map.has(hostId)) map.set(hostId, []);
    map.get(hostId)!.push(vm);
  }
  return map;
});

// --- Auto-refresh ---

let refreshInterval: ReturnType<typeof setInterval> | null = null;

export function startVmRefresh(intervalMs = 5000): void {
  stopVmRefresh();
  fetchVms(); // Immediate first fetch
  refreshInterval = setInterval(fetchVms, intervalMs);
}

export function stopVmRefresh(): void {
  if (refreshInterval) {
    clearInterval(refreshInterval);
    refreshInterval = null;
  }
}

// --- API Actions ---

export async function fetchVms(): Promise<void> {
  try {
    vmLoading.set(true);
    vmError.set(null);
    const result = await listVms();
    if (Array.isArray(result)) {
      vms.set(result);
    } else if (result && 'data' in result) {
      // Paginated response
      vms.set((result as any).data);
    }
  } catch (err) {
    vmError.set(err instanceof Error ? err.message : 'Failed to fetch VMs');
  } finally {
    vmLoading.set(false);
  }
}

export async function createVmAction(name: string, vcpus: number, memoryMb: number, pqcEnabled = false, hostId?: string, isoPath?: string, diskSizeGb?: number, bootOrder?: string): Promise<VmInfo | null> {
  try {
    vmError.set(null);
    const vm = await createVm(name, vcpus, memoryMb, pqcEnabled, hostId, isoPath, diskSizeGb, bootOrder);
    await fetchVms(); // Refresh list
    return vm;
  } catch (err) {
    vmError.set(err instanceof Error ? err.message : 'Failed to create VM');
    return null;
  }
}

export async function deleteVmAction(vmId: string): Promise<boolean> {
  try {
    vmError.set(null);
    await deleteVm(vmId);
    // Remove from local store immediately
    vms.update(($vms) => $vms.filter((vm) => vm.id !== vmId));
    const current = get(selectedVm);
    if (current?.id === vmId) selectedVm.set(null);
    return true;
  } catch (err) {
    vmError.set(err instanceof Error ? err.message : 'Failed to delete VM');
    return false;
  }
}

export async function startVmAction(vmId: string): Promise<boolean> {
  try {
    vmError.set(null);
    await startVm(vmId);
    await fetchVms();
    return true;
  } catch (err) {
    vmError.set(err instanceof Error ? err.message : 'Failed to start VM');
    return false;
  }
}

export async function stopVmAction(vmId: string): Promise<boolean> {
  try {
    vmError.set(null);
    await stopVm(vmId);
    await fetchVms();
    return true;
  } catch (err) {
    vmError.set(err instanceof Error ? err.message : 'Failed to stop VM');
    return false;
  }
}
