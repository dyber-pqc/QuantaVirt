// ===========================================================================
// QuantaVirt GUI — API Client (dual-mode: Tauri IPC or HTTP)
// File: tools/quantavirt-gui/src/lib/api/client.ts
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================

import { logout } from '$lib/stores/auth';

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
  iso_path: string | null;
  disk_size_gb: number | null;
  tpm_mode: string | null;
  tpm_device: string | null;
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
  database: string;
  tls: string;
  pqc_tls: boolean;
  tls_kex: string;
  services: Record<string, boolean>;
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

// In a browser the default is the page's own origin (in dev mode the Vite
// proxy handles /api/* -> localhost:8443). The desktop app has no such
// origin and needs an address.
const DEFAULT_BASE_URL = '';
const DEFAULT_DESKTOP_URL = 'https://localhost:8443';
let baseUrl = DEFAULT_BASE_URL;

/** Change QuantaCenter's address. A login is for one server, so it ends. */
export function setBaseUrl(url: string) {
  const next = url.trim().replace(/\/+$/, '');
  if (next === baseUrl) return;
  baseUrl = next;
  if (typeof localStorage !== 'undefined') {
    localStorage.setItem('quantavirt_base_url', next);
  }
  logout();
}

export function getBaseUrl(): string {
  return baseUrl;
}

/** Restore base URL from localStorage (called once at startup) */
export function restoreBaseUrl(): void {
  const saved =
    typeof localStorage !== 'undefined' ? localStorage.getItem('quantavirt_base_url') : null;
  baseUrl = saved || (isTauri() ? DEFAULT_DESKTOP_URL : DEFAULT_BASE_URL);
}

// --- Detect Tauri ---

// Tauri 2 always defines __TAURI_INTERNALS__; __TAURI__ is there only with
// withGlobalTauri.
export function isTauri(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;
}

// --- Trusted certificates (desktop app) ---

// QuantaCenter usually has a self-signed certificate. As with SSH host keys,
// the user compares its fingerprint once and the app then accepts only that
// certificate for that address. Browsers do their own checking.
const CERTS_KEY = 'quantavirt_trusted_certs';

function trustedCerts(): Record<string, string> {
  try {
    return JSON.parse(localStorage.getItem(CERTS_KEY) || '{}');
  } catch {
    return {};
  }
}

/** Accept only the certificate with this SHA-256 fingerprint from `server`. */
export function trustCertificate(server: string, fingerprint: string): void {
  localStorage.setItem(CERTS_KEY, JSON.stringify({ ...trustedCerts(), [server]: fingerprint }));
}

// --- Requests ---

/** A failed request. `status` is set if QuantaCenter answered. */
export class ApiError extends Error {
  status?: number;
  /** The certificate the server showed, if it is not trusted. */
  certificate?: { fingerprint: string; changed: boolean };
}

function currentToken(): string | null {
  return typeof localStorage !== 'undefined' ? localStorage.getItem('quantavirt_token') : null;
}

/** Run one of the app's commands (src-tauri/src). */
async function appCommand(command: string, args: Record<string, unknown>): Promise<any> {
  const { invoke } = await import('@tauri-apps/api/core');
  try {
    return await invoke(command, args);
  } catch (e: any) {
    const err = new ApiError(e?.message || String(e));
    err.status = e?.status;
    if (e?.kind === 'certificate') {
      err.certificate = { fingerprint: e.fingerprint, changed: e.changed };
    }
    throw err;
  }
}

/** Run one that connects to QuantaCenter. */
function desktopCommand(command: string, args: Record<string, unknown>, token: string | null): Promise<any> {
  const connection = { server: baseUrl, pin: trustedCerts()[baseUrl] ?? null, token };
  return appCommand(command, { connection, ...args });
}

function desktopRequest(method: string, path: string, body: unknown, token: string | null): Promise<any> {
  const text = body === undefined ? null : JSON.stringify(body);
  return desktopCommand('api_request', { method, path, body: text }, token);
}

async function browserRequest(method: string, path: string, body: unknown, token: string | null): Promise<any> {
  const headers: Record<string, string> = {};
  if (token) headers['Authorization'] = `Bearer ${token}`;
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const res = await fetch(`${baseUrl}${path}`, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (!res.ok) {
    const data = await res.json().catch(() => ({}));
    const err = new ApiError(data.error || res.statusText || `HTTP ${res.status}`);
    err.status = res.status;
    throw err;
  }
  const text = await res.text();
  return text ? JSON.parse(text) : undefined;
}

function send(method: string, path: string, body: unknown, token: string | null): Promise<any> {
  return (isTauri() ? desktopRequest : browserRequest)(method, path, body, token);
}

const SESSION_EXPIRED = 'Session expired. Please log in again.';

/** Do something as the logged-in user; back to the login page on 401. */
async function asUser<T>(action: (token: string | null) => Promise<T>): Promise<T> {
  const token = currentToken();
  try {
    return await action(token);
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) {
      // Not if the user has logged in again since this request was sent.
      if (currentToken() === token) logout(SESSION_EXPIRED);
      throw new Error(SESSION_EXPIRED);
    }
    throw e;
  }
}

const request = <T>(method: string, path: string, body?: unknown): Promise<T> =>
  asUser((token) => send(method, path, body, token));

export const apiGet = <T = any>(path: string): Promise<T> => request<T>('GET', path);
export const apiPost = <T = any>(path: string, body?: unknown): Promise<T> => request<T>('POST', path, body);
export const apiPut = <T = any>(path: string, body?: unknown): Promise<T> => request<T>('PUT', path, body);
export const apiDel = (path: string): Promise<void> => request<void>('DELETE', path);

// --- Auth ---

export function loginApi(username: string, password: string): Promise<{ token: string }> {
  return send('POST', '/api/v1/auth/login', { username, password }, null);
}

export async function getHealth(): Promise<ClusterHealth> {
  return apiGet('/api/v1/cluster/health');
}

// --- Cluster ---

export const getClusterStatus = (): Promise<ClusterStatus> => apiGet('/api/v1/cluster/status');
export const getClusterHealth = (): Promise<ClusterHealth> => apiGet('/api/v1/cluster/health');
export const getClusterEvents = (limit = 50): Promise<EventInfo[]> => apiGet<any>(`/api/v1/cluster/events?limit=${limit}`).then(r => r.data || r);

// --- Hosts ---

export const listHosts = (): Promise<HostInfo[]> => apiGet<any>('/api/v1/hosts').then(r => r.data || r);
export const getHost = (id: string): Promise<HostInfo> => apiGet(`/api/v1/hosts/${id}`);
export const registerHost = (name: string, address: string, vcpus_total?: number, memory_mb?: number, pqc_capable?: boolean): Promise<HostInfo> =>
  apiPost('/api/v1/hosts', { name, address, vcpus_total, memory_mb, pqc_capable });
export const deregisterHost = (id: string): Promise<void> => apiDel(`/api/v1/hosts/${id}`);
export const setHostMaintenance = (id: string, enable: boolean): Promise<HostInfo> => apiPut(`/api/v1/hosts/${id}/maintenance`, { enable });

// --- VMs ---

export const listVms = (): Promise<VmInfo[]> => apiGet<any>('/api/v1/vms').then(r => r.data || r);
export const getVm = (id: string): Promise<VmInfo> => apiGet(`/api/v1/vms/${id}`);
export const createVm = (name: string, vcpus: number, memoryMb: number, pqcEnabled = false, hostId?: string, isoPath?: string, diskSizeGb?: number, bootOrder?: string, gpuDevice?: string, cloudInitHostname?: string, cloudInitSshKeys?: string[], portForwards?: PortForwardRequest[], tpmMode?: string, tpmDevice?: string): Promise<VmInfo> =>
  apiPost('/api/v1/vms', { name, vcpus, memory_mb: memoryMb, pqc_enabled: pqcEnabled, host_id: hostId || null, iso_path: isoPath || null, disk_size_gb: diskSizeGb ?? null, boot_order: bootOrder || null, gpu_device: gpuDevice || null, cloud_init_hostname: cloudInitHostname || null, cloud_init_ssh_keys: cloudInitSshKeys?.length ? cloudInitSshKeys : null, port_forwards: portForwards?.length ? portForwards : null, tpm_mode: tpmMode || null, tpm_device: tpmDevice || null });
export const startVm = (id: string): Promise<VmInfo> => apiPost(`/api/v1/vms/${id}/start`);
export const stopVm = (id: string): Promise<VmInfo> => apiPost(`/api/v1/vms/${id}/stop`);
export const deleteVm = (id: string): Promise<void> => apiDel(`/api/v1/vms/${id}`);

// --- VM Cloning & Templates ---

export interface TemplateInfo {
  id: string;
  name: string;
  description: string;
  source_vm_id: string;
  vcpus: number;
  memory_mb: number;
  disk_size_gb: number | null;
  pqc_enabled: boolean;
  created_at: string;
}

export const cloneVm = (vmId: string, newName: string): Promise<VmInfo> =>
  apiPost(`/api/v1/vms/${vmId}/clone`, { name: newName });
export const createTemplate = (vmId: string, name: string, description: string): Promise<TemplateInfo> =>
  apiPost('/api/v1/templates', { vm_id: vmId, name, description });
export const listTemplates = (): Promise<TemplateInfo[]> =>
  apiGet<any>('/api/v1/templates').then(r => r.data || r);
export const deployTemplate = (templateId: string, vmName: string): Promise<VmInfo> =>
  apiPost(`/api/v1/templates/${templateId}/deploy`, { name: vmName });

// --- VM Console ---

// --- Port Forward Types ---

export interface PortForwardRequest {
  protocol: string;
  host_port: number;
  guest_port: number;
}

export interface VmConsoleInfo {
  vm_id: string;
  vm_name: string;
  host: string;
  vnc_port: number;
  websocket_url: string;
}

export const getVmConsoleInfo = (id: string): Promise<VmConsoleInfo> =>
  apiGet(`/api/v1/vms/${id}/console`);

/** Single-use, 30-second ticket for the browser console WebSocket. */
export interface ConsoleTicket {
  ticket: string;
  expires_in: number;
  websocket_path: string;
}

export const createConsoleTicket = (id: string): Promise<ConsoleTicket> =>
  apiPost(`/api/v1/vms/${id}/console/ticket`);

/** Desktop app: open a VM's console (src-tauri/src/console.rs). */
export const openDesktopConsole = (id: string, events: unknown): Promise<number> =>
  asUser((token) => desktopCommand('console_open', { path: `/api/v1/vms/${id}/console`, events }, token));

// --- Storage ---

export interface StoragePoolInfo {
  id: string;
  name: string;
  type: 'local' | 'ceph' | 'nfs';
  total_bytes: number;
  free_bytes: number;
  path_or_pool: string;
}

export const listStoragePools = (): Promise<StoragePoolInfo[]> => apiGet('/api/v1/storage/pools');
export const listDisks = (): Promise<DiskInfo[]> => apiGet<any>('/api/v1/storage').then(r => r.data || r);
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

export const listMigrations = (): Promise<MigrationInfo[]> => apiGet<any>('/api/v1/migrations').then(r => r.data || r);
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
export const listAlertRules = (): Promise<AlertRule[]> => apiGet<any>('/api/v1/metrics/alerts').then(r => r.data || r);
export const createAlertRule = (rule: Partial<AlertRule>): Promise<AlertRule> =>
  apiPost('/api/v1/metrics/alerts', rule);
export const deleteAlertRule = (id: string): Promise<void> => apiDel(`/api/v1/metrics/alerts/${id}`);
export const getFiringAlerts = (): Promise<AlertEvent[]> => apiGet<any>('/api/v1/metrics/alerts/firing').then(r => r.data || r);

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
  /** Where QuantaCenter keeps it, e.g. an uploaded ISO. */
  file_path: string | null;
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
  apiGet<any>(`/api/v1/images${type ? `?type=${type}` : ''}`).then(r => r.data || r);
export const getImage = (id: string): Promise<ImageInfo> => apiGet(`/api/v1/images/${id}`);
export const createImage = (data: Partial<ImageInfo>): Promise<ImageInfo> =>
  apiPost('/api/v1/images', data);
export const deleteImage = (id: string): Promise<void> => apiDel(`/api/v1/images/${id}`);
export const getRegistrySummary = (): Promise<RegistrySummary> => apiGet('/api/v1/images/summary');

/** Told how much of the file has been sent, in percent. */
type Progress = (percent: number) => void;

const UPLOAD_CANCELLED = 'The upload was cancelled.';

async function browserUpload(file: File, name: string, token: string | null, progress: Progress, signal: AbortSignal): Promise<ImageInfo> {
  const form = new FormData();
  form.append('name', name);
  form.append('file', file);
  // Not fetch, which does not report progress.
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open('POST', `${baseUrl}/api/v1/images/upload`);
    if (token) xhr.setRequestHeader('Authorization', `Bearer ${token}`);
    xhr.upload.onprogress = (e) => {
      if (e.lengthComputable) progress((e.loaded / e.total) * 100);
    };
    xhr.onload = () => {
      let answer: any = {};
      try {
        answer = JSON.parse(xhr.responseText);
      } catch {}
      if (xhr.status === 201) {
        resolve(answer);
        return;
      }
      const err = new ApiError(answer.error || xhr.statusText || `HTTP ${xhr.status}`);
      err.status = xhr.status;
      reject(err);
    };
    xhr.onerror = () => reject(new ApiError('The connection to QuantaCenter was lost'));
    xhr.onabort = () => reject(new ApiError(UPLOAD_CANCELLED));
    signal.addEventListener('abort', () => xhr.abort());
    xhr.send(form);
  });
}

/** The app makes the request and gets the file in pieces (src-tauri/src/upload.rs). */
async function desktopUpload(file: File, name: string, token: string | null, progress: Progress, signal: AbortSignal): Promise<ImageInfo> {
  const { invoke } = await import('@tauri-apps/api/core');
  const id = await desktopCommand('upload_open', { name, fileName: file.name, size: file.size }, token);
  const cancel = () => invoke('upload_cancel', { id }).catch(() => {});
  // At once, even while a piece is waiting for a slow connection.
  signal.addEventListener('abort', cancel);
  const PIECE = 4 * 1024 * 1024;
  try {
    for (let at = 0; at < file.size && !signal.aborted; at += PIECE) {
      const piece = new Uint8Array(await file.slice(at, at + PIECE).arrayBuffer());
      const more = await invoke('upload_send', piece, { headers: { 'session-id': String(id) } });
      if (!more) break; // upload_finish says why
      progress((Math.min(at + PIECE, file.size) / file.size) * 100);
    }
    if (signal.aborted) throw new ApiError(UPLOAD_CANCELLED);
    return await appCommand('upload_finish', { id });
  } catch (e: any) {
    cancel();
    if (signal.aborted) throw new ApiError(UPLOAD_CANCELLED);
    throw e instanceof Error ? e : new ApiError(String(e));
  } finally {
    signal.removeEventListener('abort', cancel);
  }
}

/** Upload an ISO file to the image registry. */
export async function uploadImage(file: File, name: string, progress: Progress, signal: AbortSignal): Promise<ImageInfo> {
  // Ask first: a server that refuses the login or the role does so without
  // reading the file, and the answer can get lost while it is being sent.
  const { effective_permissions } = await apiGet('/api/v1/auth/permissions');
  if (!effective_permissions.images.write) {
    throw new ApiError('You need the operator role to upload images.');
  }
  const upload = isTauri() ? desktopUpload : browserUpload;
  return asUser((token) => upload(file, name, token, progress, signal));
}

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

export const listStacks = (): Promise<StackInfo[]> => apiGet<any>('/api/v1/stacks').then(r => r.data || r);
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
export const listDrPairs = (): Promise<DrPair[]> => apiGet<any>('/api/v1/dr/pairs').then(r => r.data || r);
export const createDrPair = (remoteUrl: string): Promise<DrPair> =>
  apiPost('/api/v1/dr/pairs', { remote_url: remoteUrl });
export const deleteDrPair = (id: string): Promise<void> => apiDel(`/api/v1/dr/pairs/${id}`);
export const drFailover = (pairId: string, mode = 'planned'): Promise<FailoverResult> =>
  apiPost(`/api/v1/dr/failover/${pairId}`, { mode });
export const drFailback = (pairId: string): Promise<FailoverResult> =>
  apiPost(`/api/v1/dr/failback/${pairId}`);
export const drTestFailover = (pairId: string): Promise<FailoverResult> =>
  apiPost(`/api/v1/dr/test/${pairId}`);

// --- QuantaSAN (Distributed Storage) ---

export interface SanStatus {
  pools_total: number;
  pools_active: number;
  volumes_total: number;
  volumes_healthy: number;
  total_capacity_bytes: number;
  used_bytes: number;
}

export interface SanPool {
  id: string;
  name: string;
  state: string;
  total_bytes: number;
  used_bytes: number;
  created_at: string;
}

export interface PoolMember {
  pool_id: string;
  host_id: string;
  disk_path: string;
  capacity_bytes: number;
  used_bytes: number;
  state: string;
}

export interface SanVolume {
  id: string;
  name: string;
  pool_id: string;
  size_bytes: number;
  replicas: number;
  state: string;
  encryption_enabled: boolean;
  vm_id: string | null;
  created_at: string;
}

export interface VolumeHealth {
  volume_id: string;
  total_chunks: number;
  synced_chunks: number;
  degraded_chunks: number;
  missing_chunks: number;
}

export const getSanStatus = (): Promise<SanStatus> => apiGet('/api/v1/san/status');
export const listSanPools = (): Promise<SanPool[]> => apiGet<any>('/api/v1/san/pools').then(r => r.data || r);
export const getSanPool = (id: string): Promise<SanPool> => apiGet(`/api/v1/san/pools/${id}`);
export const createSanPool = (name: string): Promise<SanPool> =>
  apiPost('/api/v1/san/pools', { name });
export const deleteSanPool = (id: string): Promise<void> => apiDel(`/api/v1/san/pools/${id}`);
export const listPoolMembers = (poolId: string): Promise<PoolMember[]> =>
  apiGet<any>(`/api/v1/san/pools/${poolId}/members`).then(r => r.data || r);
export const listSanVolumes = (): Promise<SanVolume[]> => apiGet<any>('/api/v1/san/volumes').then(r => r.data || r);
export const getSanVolume = (id: string): Promise<SanVolume> => apiGet(`/api/v1/san/volumes/${id}`);
export const createSanVolume = (name: string, poolId: string, sizeBytes: number, replicas = 3): Promise<SanVolume> =>
  apiPost('/api/v1/san/volumes', { name, pool_id: poolId, size_bytes: sizeBytes, replicas });
export const deleteSanVolume = (id: string): Promise<void> => apiDel(`/api/v1/san/volumes/${id}`);
export const attachSanVolume = (volumeId: string, vmId: string): Promise<SanVolume> =>
  apiPost(`/api/v1/san/volumes/${volumeId}/attach`, { vm_id: vmId });
export const detachSanVolume = (volumeId: string): Promise<SanVolume> =>
  apiPost(`/api/v1/san/volumes/${volumeId}/detach`);
export const getVolumeHealth = (volumeId: string): Promise<VolumeHealth> =>
  apiGet(`/api/v1/san/volumes/${volumeId}/health`);

// --- QuantaNet (Software-Defined Networking) ---

export interface SdnStatus {
  networks_total: number;
  networks_active: number;
  ports_total: number;
  security_groups_total: number;
  tunnels_up: number;
}

export interface SdnNetwork {
  id: string;
  name: string;
  vni: number;
  subnet: string;
  gateway: string | null;
  dhcp_start: string | null;
  dhcp_end: string | null;
  mtu: number;
  pqc_encrypted: boolean;
  state: string;
  created_at: string;
}

export interface SecurityGroup {
  id: string;
  name: string;
  network_id: string;
  description: string;
}

export interface FirewallRule {
  id: string;
  sg_id: string;
  direction: string;
  protocol: string | null;
  port_min: number | null;
  port_max: number | null;
  remote_sg_id: string | null;
  remote_cidr: string | null;
  action: string;
  priority: number;
}

export interface SdnPort {
  id: string;
  network_id: string;
  vm_id: string;
  mac: string;
  ip: string | null;
  sg_ids: string;
  host_id: string;
  state: string;
}

export const getSdnStatus = (): Promise<SdnStatus> => apiGet('/api/v1/sdn/status');
export const listSdnNetworks = (): Promise<SdnNetwork[]> => apiGet<any>('/api/v1/sdn/networks').then(r => r.data || r);
export const getSdnNetwork = (id: string): Promise<SdnNetwork> => apiGet(`/api/v1/sdn/networks/${id}`);
export const createSdnNetwork = (name: string, vni: number, subnet: string, gateway?: string): Promise<SdnNetwork> =>
  apiPost('/api/v1/sdn/networks', { name, vni, subnet, gateway });
export const deleteSdnNetwork = (id: string): Promise<void> => apiDel(`/api/v1/sdn/networks/${id}`);
export const listSdnPorts = (): Promise<SdnPort[]> => apiGet<any>('/api/v1/sdn/ports').then(r => r.data || r);
export const createSdnPort = (networkId: string, vmId: string, mac: string, hostId: string, ip?: string): Promise<SdnPort> =>
  apiPost('/api/v1/sdn/ports', { network_id: networkId, vm_id: vmId, mac, host_id: hostId, ip });
export const deleteSdnPort = (id: string): Promise<void> => apiDel(`/api/v1/sdn/ports/${id}`);
export const listSecurityGroups = (): Promise<SecurityGroup[]> => apiGet<any>('/api/v1/sdn/security-groups').then(r => r.data || r);
export const createSecurityGroup = (name: string, networkId: string, description = ''): Promise<SecurityGroup> =>
  apiPost('/api/v1/sdn/security-groups', { name, network_id: networkId, description });
export const deleteSecurityGroup = (id: string): Promise<void> => apiDel(`/api/v1/sdn/security-groups/${id}`);
export const listFirewallRules = (sgId: string): Promise<FirewallRule[]> =>
  apiGet<any>(`/api/v1/sdn/security-groups/${sgId}/rules`).then(r => r.data || r);
export const createFirewallRule = (sgId: string, direction: string, action: string, protocol?: string, portMin?: number, portMax?: number): Promise<FirewallRule> =>
  apiPost(`/api/v1/sdn/security-groups/${sgId}/rules`, { direction, action, protocol, port_min: portMin, port_max: portMax });
export const deleteFirewallRule = (id: string): Promise<void> => apiDel(`/api/v1/sdn/rules/${id}`);

// --- Guest Agent ---

export interface GuestAgentInfo {
  vm_id: string;
  agent_version: string | null;
  os_type: string | null;
  os_name: string | null;
  hostname: string | null;
  state: string;
  last_heartbeat: string | null;
  capabilities: string;
  guest_info: string;
}

export interface GuestDetailInfo {
  hostname: string | null;
  os_type: string | null;
  os_name: string | null;
  kernel_version: string | null;
  uptime_secs: number | null;
  memory_total_kb: number | null;
  memory_free_kb: number | null;
  memory_available_kb: number | null;
  interfaces: GuestInterfaceInfo[];
  disk_usage: GuestDiskUsage[];
}

export interface GuestInterfaceInfo {
  name: string;
  mac: string;
  ipv4: string[];
  ipv6: string[];
}

export interface GuestDiskUsage {
  mount: string;
  total_gb: number;
  used_gb: number;
}

export const listGuestAgents = (): Promise<GuestAgentInfo[]> => apiGet<any>('/api/v1/guest/agents').then(r => r.data || r);
export const getGuestAgent = (vmId: string): Promise<GuestAgentInfo> =>
  apiGet(`/api/v1/guest/agents/${vmId}`);
export const guestShutdown = (vmId: string, mode = 'graceful'): Promise<unknown> =>
  apiPost(`/api/v1/guest/vms/${vmId}/shutdown`, { mode });
export const guestExec = (vmId: string, command: string, args: string[] = []): Promise<unknown> =>
  apiPost(`/api/v1/guest/vms/${vmId}/exec`, { command, args });
export const guestFreezeFs = (vmId: string): Promise<unknown> =>
  apiPost(`/api/v1/guest/vms/${vmId}/freeze`);
export const guestThawFs = (vmId: string): Promise<unknown> =>
  apiPost(`/api/v1/guest/vms/${vmId}/thaw`);
export const guestInfo = (vmId: string): Promise<GuestDetailInfo> =>
  apiGet(`/api/v1/guest/vms/${vmId}/info`);
