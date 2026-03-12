// ===========================================================================
// QuantaVirt GUI — API Client (dual-mode: Tauri IPC or HTTP)
// File: tools/quantavirt-gui/src/lib/api/client.ts
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================

// --- Types ---

export interface VmInfo {
  id: string;
  name: string;
  host_id: string | null;
  state: string;
  vcpus: number;
  memory_mb: number;
  pqc_enabled: boolean;
  created_at: string;
  started_at: string | null;
}

export interface HostInfo {
  id: string;
  name: string;
  address: string;
  state: string;
  vcpus_total: number;
  vcpus_used: number;
  memory_mb: number;
  memory_used: number;
  pqc_capable: boolean;
  version: string | null;
  last_seen: string | null;
  created_at: string;
}

export interface DiskInfo {
  id: string;
  name: string;
  host_id: string | null;
  vm_id: string | null;
  format: string;
  size_bytes: number;
  state: string;
  created_at: string;
}

export interface MigrationInfo {
  id: string;
  vm_id: string;
  src_host: string;
  dst_host: string;
  state: string;
  started_at: string | null;
  completed_at: string | null;
  error: string | null;
}

export interface ClusterStatus {
  hosts_total: number;
  hosts_online: number;
  vms_total: number;
  vms_running: number;
  vcpus_total: number;
  vcpus_used: number;
  memory_total_mb: number;
  memory_used_mb: number;
  pqc_tls: boolean;
}

export interface ClusterHealth {
  status: string;
  hosts_online: number;
  hosts_offline: number;
  hosts_maintenance: number;
}

export interface EventInfo {
  id: number;
  timestamp: string;
  entity_type: string;
  entity_id: string;
  action: string;
  details: string | null;
}

export interface CryptoSummary {
  pqc_tls_enabled: boolean;
  key_exchange: string;
  hosts_pqc_capable: number;
  hosts_total: number;
}

export interface NetworkSummary {
  hosts_with_networking: number;
  message: string;
}

// --- Config ---

// In browser dev mode, use relative paths so Vite proxies to QuantaCenter.
// In Tauri mode, the Rust backend proxies directly.
let baseUrl = '';

export function setBaseUrl(url: string) {
  baseUrl = url;
}

export function getBaseUrl(): string {
  return baseUrl;
}

// --- Detect Tauri ---

function isTauri(): boolean {
  return typeof window !== 'undefined' && '__TAURI__' in window;
}

// --- HTTP helpers ---

async function apiGet<T>(path: string): Promise<T> {
  if (isTauri()) {
    const { invoke } = await import('@tauri-apps/api/tauri');
    return invoke('api_get', { path });
  }
  const res = await fetch(`${baseUrl}${path}`);
  if (!res.ok) {
    const body = await res.json().catch(() => ({ error: res.statusText }));
    throw new Error(body.error || res.statusText);
  }
  return res.json();
}

async function apiPost<T>(path: string, body?: unknown): Promise<T> {
  if (isTauri()) {
    const { invoke } = await import('@tauri-apps/api/tauri');
    return invoke('api_post', { path, body: body ? JSON.stringify(body) : null });
  }
  const res = await fetch(`${baseUrl}${path}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: body ? JSON.stringify(body) : undefined,
  });
  if (!res.ok) {
    const data = await res.json().catch(() => ({ error: res.statusText }));
    throw new Error(data.error || res.statusText);
  }
  if (res.status === 204) return undefined as T;
  return res.json();
}

async function apiPut<T>(path: string, body?: unknown): Promise<T> {
  if (isTauri()) {
    const { invoke } = await import('@tauri-apps/api/tauri');
    return invoke('api_put', { path, body: body ? JSON.stringify(body) : null });
  }
  const res = await fetch(`${baseUrl}${path}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: body ? JSON.stringify(body) : undefined,
  });
  if (!res.ok) {
    const data = await res.json().catch(() => ({ error: res.statusText }));
    throw new Error(data.error || res.statusText);
  }
  return res.json();
}

async function apiDel(path: string): Promise<void> {
  if (isTauri()) {
    const { invoke } = await import('@tauri-apps/api/tauri');
    return invoke('api_delete', { path });
  }
  const res = await fetch(`${baseUrl}${path}`, { method: 'DELETE' });
  if (!res.ok && res.status !== 204) {
    const data = await res.json().catch(() => ({ error: res.statusText }));
    throw new Error(data.error || res.statusText);
  }
}

// --- Cluster ---

export const getClusterStatus = (): Promise<ClusterStatus> => apiGet('/api/v1/cluster/status');
export const getClusterHealth = (): Promise<ClusterHealth> => apiGet('/api/v1/cluster/health');
export const getClusterEvents = (limit = 50): Promise<EventInfo[]> => apiGet(`/api/v1/cluster/events?limit=${limit}`);

// --- Hosts ---

export const listHosts = (): Promise<HostInfo[]> => apiGet('/api/v1/hosts');
export const getHost = (id: string): Promise<HostInfo> => apiGet(`/api/v1/hosts/${id}`);
export const registerHost = (name: string, address: string, vcpus_total?: number, memory_mb?: number, pqc_capable?: boolean): Promise<HostInfo> =>
  apiPost('/api/v1/hosts', { name, address, vcpus_total, memory_mb, pqc_capable });
export const deregisterHost = (id: string): Promise<void> => apiDel(`/api/v1/hosts/${id}`);
export const setHostMaintenance = (id: string, enable: boolean): Promise<HostInfo> => apiPut(`/api/v1/hosts/${id}/maintenance`, { enable });

// --- VMs ---

export const listVms = (): Promise<VmInfo[]> => apiGet('/api/v1/vms');
export const getVm = (id: string): Promise<VmInfo> => apiGet(`/api/v1/vms/${id}`);
export const createVm = (name: string, vcpus: number, memoryMb: number, pqcEnabled = false, hostId?: string): Promise<VmInfo> =>
  apiPost('/api/v1/vms', { name, vcpus, memory_mb: memoryMb, pqc_enabled: pqcEnabled, host_id: hostId || null });
export const startVm = (id: string): Promise<VmInfo> => apiPost(`/api/v1/vms/${id}/start`);
export const stopVm = (id: string): Promise<VmInfo> => apiPost(`/api/v1/vms/${id}/stop`);
export const deleteVm = (id: string): Promise<void> => apiDel(`/api/v1/vms/${id}`);

// --- Storage ---

export const listDisks = (): Promise<DiskInfo[]> => apiGet('/api/v1/storage');
export const getDisk = (id: string): Promise<DiskInfo> => apiGet(`/api/v1/storage/${id}`);
export const createDisk = (name: string, sizeBytes: number, format = 'qcow2', hostId?: string): Promise<DiskInfo> =>
  apiPost('/api/v1/storage', { name, size_bytes: sizeBytes, format, host_id: hostId || null });
export const deleteDisk = (id: string): Promise<void> => apiDel(`/api/v1/storage/${id}`);
export const attachDisk = (diskId: string, vmId: string): Promise<DiskInfo> => apiPost(`/api/v1/storage/${diskId}/attach`, { vm_id: vmId });
export const detachDisk = (diskId: string): Promise<DiskInfo> => apiPost(`/api/v1/storage/${diskId}/detach`);

// --- Network ---

export const getNetworkSummary = (): Promise<NetworkSummary> => apiGet('/api/v1/networks/summary');

// --- Crypto ---

export const getCryptoStatus = (): Promise<CryptoSummary> => apiGet('/api/v1/crypto/status');

// --- Migrations ---

export const listMigrations = (): Promise<MigrationInfo[]> => apiGet('/api/v1/migrations');
export const triggerMigration = (vmId: string, dstHostId: string): Promise<MigrationInfo> =>
  apiPost('/api/v1/migrations/trigger', { vm_id: vmId, dst_host_id: dstHostId });

// --- HA (High Availability) ---

export interface HaStatus {
  enabled: boolean;
  hosts_protected: number;
  vms_protected: number;
  hosts_faulted: number;
}

export interface HaEvent {
  id: number;
  timestamp: string;
  event_type: string;
  entity_id: string;
  details: string;
}

export interface HaPolicy {
  vm_id: string;
  enabled: boolean;
  priority: number;
  restart_order: number;
}

export const getHaStatus = (): Promise<HaStatus> => apiGet('/api/v1/ha/status');
export const getHaEvents = (): Promise<HaEvent[]> => apiGet('/api/v1/ha/events');
export const getVmHaPolicy = (vmId: string): Promise<HaPolicy> => apiGet(`/api/v1/ha/vms/${vmId}`);
export const setVmHa = (vmId: string, enabled: boolean, priority = 0): Promise<HaPolicy> =>
  apiPut(`/api/v1/ha/vms/${vmId}`, { enabled, priority });
export const simulateFailover = (hostId: string): Promise<unknown> =>
  apiPost(`/api/v1/ha/simulate/${hostId}`);

// --- Metrics & Alerts ---

export interface MetricSample {
  id: number;
  timestamp: string;
  host_id: string;
  metric_name: string;
  value: number;
}

export interface AlertRule {
  id: string;
  name: string;
  metric_name: string;
  operator: string;
  threshold: number;
  severity: string;
  enabled: boolean;
}

export interface AlertEvent {
  id: number;
  rule_id: string;
  host_id: string | null;
  state: string;
  fired_at: string;
  value: number | null;
}

export const queryMetrics = (host: string, metric: string, range = '1h'): Promise<MetricSample[]> =>
  apiGet(`/api/v1/metrics/query?host=${host}&metric=${metric}&range=${range}`);
export const getHostMetricsSummary = (hostId: string): Promise<MetricSample[]> =>
  apiGet(`/api/v1/metrics/hosts/${hostId}/summary`);
export const listAlertRules = (): Promise<AlertRule[]> => apiGet('/api/v1/metrics/alerts');
export const createAlertRule = (rule: Partial<AlertRule>): Promise<AlertRule> =>
  apiPost('/api/v1/metrics/alerts', rule);
export const deleteAlertRule = (id: string): Promise<void> => apiDel(`/api/v1/metrics/alerts/${id}`);
export const getFiringAlerts = (): Promise<AlertEvent[]> => apiGet('/api/v1/metrics/alerts/firing');

// --- DRS (Distributed Resource Scheduler) ---

export interface DrsConfig {
  mode: string;
  threshold: number;
  max_migrations_per_cycle: number;
  interval_secs: number;
  enabled: boolean;
}

export interface DrsRecommendation {
  id: string;
  vm_id: string;
  src_host_id: string;
  dst_host_id: string;
  benefit: number;
  state: string;
  reason: string | null;
}

export const getDrsStatus = (): Promise<DrsConfig> => apiGet('/api/v1/drs/status');
export const updateDrsConfig = (config: Partial<DrsConfig>): Promise<DrsConfig> =>
  apiPost('/api/v1/drs/config', config);
export const getDrsRecommendations = (): Promise<DrsRecommendation[]> =>
  apiGet('/api/v1/drs/recommendations');
export const approveDrsRecommendation = (id: string): Promise<void> =>
  apiPost(`/api/v1/drs/approve/${id}`);
export const runDrs = (): Promise<unknown> => apiPost('/api/v1/drs/run');

// --- Image Registry ---

export interface ImageInfo {
  id: string;
  name: string;
  version: string;
  image_type: string;
  format: string;
  size_bytes: number;
  checksum: string | null;
  tags: string;
  description: string | null;
  created_at: string;
}

export interface RegistrySummary {
  total_images: number;
  templates: number;
  isos: number;
  snapshots: number;
  total_size_bytes: number;
}

export const listImages = (type?: string): Promise<ImageInfo[]> =>
  apiGet(`/api/v1/images${type ? `?type=${type}` : ''}`);
export const getImage = (id: string): Promise<ImageInfo> => apiGet(`/api/v1/images/${id}`);
export const createImage = (data: Partial<ImageInfo>): Promise<ImageInfo> =>
  apiPost('/api/v1/images', data);
export const deleteImage = (id: string): Promise<void> => apiDel(`/api/v1/images/${id}`);
export const getRegistrySummary = (): Promise<RegistrySummary> => apiGet('/api/v1/images/summary');

// --- Stacks (IaC) ---

export interface StackInfo {
  id: string;
  name: string;
  state: string;
  vm_count: number;
  created_at: string;
}

export interface ApplyResult {
  stack_name: string;
  created: string[];
  updated: string[];
  unchanged: string[];
  errors: string[];
}

export const listStacks = (): Promise<StackInfo[]> => apiGet('/api/v1/stacks');
export const getStack = (name: string): Promise<StackInfo> => apiGet(`/api/v1/stacks/${name}`);
export const applyStack = (definition: string): Promise<ApplyResult> =>
  apiPost('/api/v1/stacks/apply', { definition });
export const planStack = (definition: string): Promise<ApplyResult> =>
  apiPost('/api/v1/stacks/plan', { definition });
export const destroyStack = (name: string): Promise<string[]> => apiDel(`/api/v1/stacks/${name}`) as unknown as Promise<string[]>;

// --- DR (Disaster Recovery) ---

export interface DrStatus {
  pairs_total: number;
  pairs_active: number;
  vms_protected: number;
}

export interface DrPair {
  id: string;
  remote_url: string;
  state: string;
  last_sync: string | null;
  replication_lag_secs: number;
}

export interface FailoverResult {
  mode: string;
  vms_activated: number;
  vms_failed: number;
  message: string;
}

export const getDrStatus = (): Promise<DrStatus> => apiGet('/api/v1/dr/status');
export const listDrPairs = (): Promise<DrPair[]> => apiGet('/api/v1/dr/pairs');
export const createDrPair = (remoteUrl: string): Promise<DrPair> =>
  apiPost('/api/v1/dr/pairs', { remote_url: remoteUrl });
export const deleteDrPair = (id: string): Promise<void> => apiDel(`/api/v1/dr/pairs/${id}`);
export const drFailover = (pairId: string, mode = 'planned'): Promise<FailoverResult> =>
  apiPost(`/api/v1/dr/failover/${pairId}`, { mode });
export const drFailback = (pairId: string): Promise<FailoverResult> =>
  apiPost(`/api/v1/dr/failback/${pairId}`);
export const drTestFailover = (pairId: string): Promise<FailoverResult> =>
  apiPost(`/api/v1/dr/test/${pairId}`);
