// ===========================================================================
// QuantaVirt GUI — Host Store (reactive state with API integration)
// File: tools/quantavirt-gui/src/lib/stores/hosts.ts
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================

import { writable, derived } from 'svelte/store';
import { listHosts, registerHost, deregisterHost, setHostMaintenance } from '$lib/api/client';
import type { HostInfo } from '$lib/api/client';

// --- Stores ---

export const hosts = writable<HostInfo[]>([]);
export const hostLoading = writable<boolean>(false);
export const hostError = writable<string | null>(null);
export const selectedHost = writable<HostInfo | null>(null);

// --- Derived Stores ---

export const onlineHosts = derived(hosts, ($hosts) =>
  $hosts.filter((h) => h.state === 'online')
);

export const totalVcpus = derived(hosts, ($hosts) =>
  $hosts.reduce((sum, h) => sum + h.vcpus_total, 0)
);

export const usedVcpus = derived(hosts, ($hosts) =>
  $hosts.reduce((sum, h) => sum + h.vcpus_used, 0)
);

export const totalMemoryMb = derived(hosts, ($hosts) =>
  $hosts.reduce((sum, h) => sum + h.memory_mb, 0)
);

export const usedMemoryMb = derived(hosts, ($hosts) =>
  $hosts.reduce((sum, h) => sum + h.memory_used, 0)
);

export const pqcCapableHosts = derived(hosts, ($hosts) =>
  $hosts.filter((h) => h.pqc_capable)
);

// --- Auto-refresh ---

let refreshInterval: ReturnType<typeof setInterval> | null = null;

export function startHostRefresh(intervalMs = 10000): void {
  stopHostRefresh();
  fetchHosts();
  refreshInterval = setInterval(fetchHosts, intervalMs);
}

export function stopHostRefresh(): void {
  if (refreshInterval) {
    clearInterval(refreshInterval);
    refreshInterval = null;
  }
}

// --- API Actions ---

export async function fetchHosts(): Promise<void> {
  try {
    hostLoading.set(true);
    hostError.set(null);
    const result = await listHosts();
    if (Array.isArray(result)) {
      hosts.set(result);
    } else if (result && 'data' in result) {
      hosts.set((result as any).data);
    }
  } catch (err) {
    hostError.set(err instanceof Error ? err.message : 'Failed to fetch hosts');
  } finally {
    hostLoading.set(false);
  }
}

export async function registerHostAction(
  name: string,
  address: string,
  vcpusTotal?: number,
  memoryMb?: number,
  pqcCapable?: boolean
): Promise<HostInfo | null> {
  try {
    hostError.set(null);
    const host = await registerHost(name, address, vcpusTotal, memoryMb, pqcCapable);
    await fetchHosts();
    return host;
  } catch (err) {
    hostError.set(err instanceof Error ? err.message : 'Failed to register host');
    return null;
  }
}

export async function deregisterHostAction(hostId: string): Promise<boolean> {
  try {
    hostError.set(null);
    await deregisterHost(hostId);
    hosts.update(($hosts) => $hosts.filter((h) => h.id !== hostId));
    return true;
  } catch (err) {
    hostError.set(err instanceof Error ? err.message : 'Failed to deregister host');
    return false;
  }
}

export async function setHostMaintenanceAction(hostId: string, enable: boolean): Promise<boolean> {
  try {
    hostError.set(null);
    await setHostMaintenance(hostId, enable);
    await fetchHosts();
    return true;
  } catch (err) {
    hostError.set(err instanceof Error ? err.message : 'Failed to set maintenance mode');
    return false;
  }
}
