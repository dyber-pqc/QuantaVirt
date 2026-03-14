<script lang="ts">
  import { onMount } from 'svelte';
  import {
    getSanStatus, listSanPools, listSanVolumes, getVolumeHealth,
    createSanPool, deleteSanPool, listPoolMembers,
    createSanVolume, deleteSanVolume, attachSanVolume, detachSanVolume,
  } from '$lib/api/client';
  import type { SanStatus, SanPool, SanVolume, VolumeHealth, PoolMember } from '$lib/api/client';
  import { activeTab } from '$lib/stores/navigation';

  let status: SanStatus | null = null;
  let pools: SanPool[] = [];
  let volumes: SanVolume[] = [];
  let error = '';

  // Create pool dialog
  let showCreatePool = false;
  let newPoolName = '';

  // Create volume dialog
  let showCreateVolume = false;
  let newVolName = '';
  let newVolPoolId = '';
  let newVolSizeGb = 10;
  let newVolReplicas = 3;

  // Volume health detail
  let healthDetail: VolumeHealth | null = null;
  let healthVolId = '';
  let showHealth = false;

  // Pool members detail
  let poolMembers: PoolMember[] = [];
  let membersPoolId = '';
  let showMembers = false;

  // Attach dialog
  let showAttach = false;
  let attachVolId = '';
  let attachVmId = '';

  async function load() {
    try {
      [status, pools, volumes] = await Promise.all([
        getSanStatus(),
        listSanPools(),
        listSanVolumes(),
      ]);
      error = '';
    } catch (e: any) {
      error = e.message || 'Failed to load SAN data';
    }
  }

  onMount(load);
  export function refresh() { load(); }

  function formatBytes(bytes: number): string {
    if (bytes >= 1024 * 1024 * 1024 * 1024) return `${(bytes / (1024 ** 4)).toFixed(1)} TB`;
    if (bytes >= 1024 * 1024 * 1024) return `${(bytes / (1024 ** 3)).toFixed(1)} GB`;
    if (bytes >= 1024 * 1024) return `${(bytes / (1024 ** 2)).toFixed(1)} MB`;
    return `${bytes} B`;
  }

  function usagePercent(used: number, total: number): number {
    return total > 0 ? Math.round((used / total) * 100) : 0;
  }

  function poolName(id: string): string {
    const p = pools.find(p => p.id === id);
    return p ? p.name : id.slice(0, 8);
  }

  async function handleCreatePool() {
    if (!newPoolName.trim()) return;
    try {
      await createSanPool(newPoolName.trim());
      newPoolName = '';
      showCreatePool = false;
      await load();
    } catch (e: any) { error = e.message; }
  }

  async function handleDeletePool(id: string, name: string) {
    if (!confirm(`Delete pool "${name}"? All volumes in this pool will be destroyed.`)) return;
    try {
      await deleteSanPool(id);
      await load();
    } catch (e: any) { error = e.message; }
  }

  async function handleCreateVolume() {
    if (!newVolName.trim() || !newVolPoolId) return;
    try {
      await createSanVolume(newVolName.trim(), newVolPoolId, newVolSizeGb * 1024 * 1024 * 1024, newVolReplicas);
      newVolName = '';
      newVolPoolId = '';
      newVolSizeGb = 10;
      newVolReplicas = 3;
      showCreateVolume = false;
      await load();
    } catch (e: any) { error = e.message; }
  }

  async function handleDeleteVolume(id: string, name: string) {
    if (!confirm(`Delete volume "${name}"? This cannot be undone.`)) return;
    try {
      await deleteSanVolume(id);
      await load();
    } catch (e: any) { error = e.message; }
  }

  async function handleDetach(volId: string) {
    try {
      await detachSanVolume(volId);
      await load();
    } catch (e: any) { error = e.message; }
  }

  async function handleAttach() {
    if (!attachVolId || !attachVmId.trim()) return;
    try {
      await attachSanVolume(attachVolId, attachVmId.trim());
      attachVolId = '';
      attachVmId = '';
      showAttach = false;
      await load();
    } catch (e: any) { error = e.message; }
  }

  async function viewHealth(volId: string) {
    try {
      healthDetail = await getVolumeHealth(volId);
      healthVolId = volId;
      showHealth = true;
    } catch (e: any) { error = e.message; }
  }

  async function viewMembers(poolId: string) {
    try {
      poolMembers = await listPoolMembers(poolId);
      membersPoolId = poolId;
      showMembers = true;
    } catch (e: any) { error = e.message; }
  }

  $: tab = $activeTab;

  const tabs = [
    { id: 'summary', label: 'Overview' },
    { id: 'pools', label: 'Pools' },
    { id: 'volumes', label: 'Volumes' },
    { id: 'health', label: 'Health' },
  ];
</script>

<!-- Tab bar -->
<div class="tab-bar flex-shrink-0">
  {#each tabs as t}
    <button class="tab-item" class:active={tab === t.id} on:click={() => activeTab.set(t.id)}>
      {t.label}
    </button>
  {/each}
</div>

<!-- Content -->
<div class="flex-1 overflow-y-auto p-4">
  {#if error}
    <div class="bg-red-900/40 border border-red-800 rounded p-3 mb-4">
      <p class="text-red-300 text-xs">{error}</p>
    </div>
  {/if}

  {#if tab === 'summary'}
    {#if status}
      <div class="grid grid-cols-2 lg:grid-cols-4 gap-3 mb-4">
        <div class="bg-pve-bg-card rounded p-3 border border-pve-border">
          <div class="text-2xs text-pve-text-muted uppercase tracking-wide mb-1">Pools</div>
          <div class="text-lg font-bold text-white">{status.pools_active}/{status.pools_total}</div>
          <div class="text-2xs text-pve-text-muted">active pools</div>
        </div>
        <div class="bg-pve-bg-card rounded p-3 border border-pve-border">
          <div class="text-2xs text-pve-text-muted uppercase tracking-wide mb-1">Volumes</div>
          <div class="text-lg font-bold text-white">{status.volumes_healthy}/{status.volumes_total}</div>
          <div class="text-2xs text-pve-text-muted">healthy volumes</div>
        </div>
        <div class="bg-pve-bg-card rounded p-3 border border-pve-border">
          <div class="text-2xs text-pve-text-muted uppercase tracking-wide mb-1">Total Capacity</div>
          <div class="text-lg font-bold text-white">{formatBytes(status.total_capacity_bytes)}</div>
          <div class="text-2xs text-pve-text-muted">cluster storage</div>
        </div>
        <div class="bg-pve-bg-card rounded p-3 border border-pve-border">
          <div class="text-2xs text-pve-text-muted uppercase tracking-wide mb-1">Used</div>
          <div class="text-lg font-bold {usagePercent(status.used_bytes, status.total_capacity_bytes) > 80 ? 'text-red-400' : 'text-green-400'}">
            {usagePercent(status.used_bytes, status.total_capacity_bytes)}%
          </div>
          <div class="text-2xs text-pve-text-muted">{formatBytes(status.used_bytes)} used</div>
        </div>
      </div>

      <!-- Capacity Bar -->
      <div class="bg-pve-bg-card rounded p-4 border border-pve-border mb-4">
        <h3 class="text-xs font-semibold text-white mb-3">Cluster Storage Capacity</h3>
        <div class="w-full bg-gray-800 rounded-full h-4 overflow-hidden">
          <div
            class="h-full rounded-full transition-all {usagePercent(status.used_bytes, status.total_capacity_bytes) > 80 ? 'bg-red-500' : 'bg-quantum-500'}"
            style="width: {usagePercent(status.used_bytes, status.total_capacity_bytes)}%"
          ></div>
        </div>
        <div class="flex justify-between mt-1 text-2xs text-pve-text-muted">
          <span>{formatBytes(status.used_bytes)} used</span>
          <span>{formatBytes(status.total_capacity_bytes - status.used_bytes)} free</span>
        </div>
      </div>

      <!-- Architecture Overview -->
      <div class="grid grid-cols-1 lg:grid-cols-2 gap-4 mb-4">
        <!-- Features -->
        <div class="bg-pve-bg-card rounded p-4 border border-pve-border">
          <h3 class="text-xs font-semibold text-white mb-3">QuantaSAN Features</h3>
          <div class="grid grid-cols-1 gap-y-2 text-xs">
            <div class="flex justify-between"><span class="text-pve-text-muted">Chunk Size</span><span class="text-white">4 MB</span></div>
            <div class="flex justify-between"><span class="text-pve-text-muted">Default Replicas</span><span class="text-white">3</span></div>
            <div class="flex justify-between"><span class="text-pve-text-muted">Encryption</span><span class="text-green-400">PQC (ML-KEM-768)</span></div>
            <div class="flex justify-between"><span class="text-pve-text-muted">Protocol</span><span class="text-white">iSCSI / NVMe-oF</span></div>
            <div class="flex justify-between"><span class="text-pve-text-muted">Erasure Coding</span><span class="text-white">Reed-Solomon</span></div>
            <div class="flex justify-between"><span class="text-pve-text-muted">Replication</span><span class="text-white">Sync + Async</span></div>
          </div>
        </div>

        <!-- Data Flow -->
        <div class="bg-pve-bg-card rounded p-4 border border-pve-border">
          <h3 class="text-xs font-semibold text-white mb-3">Storage Architecture</h3>
          <div class="space-y-2 text-2xs font-mono text-pve-text-secondary">
            <div class="bg-gray-800 rounded p-2 border border-pve-border text-center">
              <span class="text-quantum-400">VM</span> &rarr; VirtIO-blk
            </div>
            <div class="text-center text-pve-text-muted">&darr;</div>
            <div class="bg-gray-800 rounded p-2 border border-pve-border text-center">
              SAN Backend &rarr; <span class="text-green-400">PQC Encrypt</span>
            </div>
            <div class="text-center text-pve-text-muted">&darr;</div>
            <div class="bg-gray-800 rounded p-2 border border-pve-border text-center">
              <span class="text-yellow-400">Chunk Store</span> (4MB) &rarr; Replicator
            </div>
            <div class="text-center text-pve-text-muted">&darr;</div>
            <div class="bg-gray-800 rounded p-2 border border-pve-border text-center">
              iSCSI / <span class="text-blue-400">NVMe-oF</span> Target
            </div>
          </div>
        </div>
      </div>
    {:else if !error}
      <div class="text-pve-text-muted text-xs">Loading SAN status...</div>
    {/if}

  {:else if tab === 'pools'}
    <!-- Create Pool button -->
    <div class="flex items-center justify-between mb-3">
      <h3 class="text-xs font-semibold text-white">Storage Pools</h3>
      <button class="pve-btn bg-quantum-700 hover:bg-quantum-600 text-white" on:click={() => showCreatePool = !showCreatePool}>
        + Create Pool
      </button>
    </div>

    <!-- Create Pool inline form -->
    {#if showCreatePool}
      <div class="bg-gray-800 rounded p-3 mb-3 border border-pve-border">
        <div class="flex items-center gap-2">
          <label class="text-2xs text-pve-text-muted">Name:</label>
          <input
            type="text"
            bind:value={newPoolName}
            placeholder="my-pool"
            class="bg-gray-700 border border-pve-border text-pve-text-primary rounded px-2 py-1 text-xs flex-1"
          />
          <button class="pve-btn bg-green-700 hover:bg-green-600 text-white" disabled={!newPoolName.trim()} on:click={handleCreatePool}>Create</button>
          <button class="pve-btn bg-gray-700 hover:bg-gray-600 text-pve-text-primary border border-pve-border" on:click={() => showCreatePool = false}>Cancel</button>
        </div>
      </div>
    {/if}

    <div class="bg-pve-bg-card rounded border border-pve-border overflow-hidden">
      <table class="w-full">
        <thead>
          <tr class="text-left text-2xs text-pve-text-muted border-b border-pve-border bg-pve-bg-card">
            <th class="px-3 py-2 font-medium">Name</th>
            <th class="px-3 py-2 font-medium">State</th>
            <th class="px-3 py-2 font-medium">Total</th>
            <th class="px-3 py-2 font-medium">Used</th>
            <th class="px-3 py-2 font-medium">Usage</th>
            <th class="px-3 py-2 font-medium">Created</th>
            <th class="px-3 py-2 font-medium text-right">Actions</th>
          </tr>
        </thead>
        <tbody>
          {#each pools as pool}
            <tr class="border-b border-pve-border/50 hover:bg-pve-bg-card-hover text-xs">
              <td class="px-3 py-2 text-white font-medium">{pool.name}</td>
              <td class="px-3 py-2">
                <span class="px-1.5 py-0.5 rounded text-2xs {pool.state === 'active' ? 'bg-green-900 text-green-300' : pool.state === 'degraded' ? 'bg-yellow-900 text-yellow-300' : 'bg-red-900 text-red-300'}">{pool.state}</span>
              </td>
              <td class="px-3 py-2 text-pve-text-secondary">{formatBytes(pool.total_bytes)}</td>
              <td class="px-3 py-2 text-pve-text-secondary">{formatBytes(pool.used_bytes)}</td>
              <td class="px-3 py-2">
                <div class="flex items-center gap-2">
                  <div class="w-16 bg-gray-800 rounded-full h-1.5">
                    <div class="h-full rounded-full {usagePercent(pool.used_bytes, pool.total_bytes) > 80 ? 'bg-red-500' : 'bg-quantum-500'}" style="width: {usagePercent(pool.used_bytes, pool.total_bytes)}%"></div>
                  </div>
                  <span class="text-2xs text-pve-text-muted">{usagePercent(pool.used_bytes, pool.total_bytes)}%</span>
                </div>
              </td>
              <td class="px-3 py-2 text-pve-text-muted text-2xs">{pool.created_at?.slice(0, 10)}</td>
              <td class="px-3 py-2 text-right">
                <button class="text-2xs text-blue-400 hover:text-blue-300 mr-2" on:click={() => viewMembers(pool.id)}>Members</button>
                <button class="text-2xs text-red-400 hover:text-red-300" on:click={() => handleDeletePool(pool.id, pool.name)}>Delete</button>
              </td>
            </tr>
          {:else}
            <tr><td colspan="7" class="px-3 py-6 text-center text-pve-text-muted text-xs">No storage pools</td></tr>
          {/each}
        </tbody>
      </table>
    </div>

    <!-- Pool Members overlay -->
    {#if showMembers}
      <div class="bg-gray-800 rounded p-4 mt-3 border border-pve-border">
        <div class="flex items-center justify-between mb-3">
          <h4 class="text-xs font-semibold text-white">Pool Members — {poolName(membersPoolId)}</h4>
          <button class="text-2xs text-pve-text-muted hover:text-white" on:click={() => showMembers = false}>Close</button>
        </div>
        {#if poolMembers.length > 0}
          <table class="w-full">
            <thead>
              <tr class="text-left text-2xs text-pve-text-muted border-b border-pve-border">
                <th class="px-2 py-1 font-medium">Host</th>
                <th class="px-2 py-1 font-medium">Disk Path</th>
                <th class="px-2 py-1 font-medium">Capacity</th>
                <th class="px-2 py-1 font-medium">Used</th>
                <th class="px-2 py-1 font-medium">State</th>
              </tr>
            </thead>
            <tbody>
              {#each poolMembers as m}
                <tr class="border-b border-pve-border/30 text-xs">
                  <td class="px-2 py-1 text-pve-text-secondary font-mono text-2xs">{m.host_id.slice(0, 8)}</td>
                  <td class="px-2 py-1 text-white font-mono text-2xs">{m.disk_path}</td>
                  <td class="px-2 py-1 text-pve-text-secondary">{formatBytes(m.capacity_bytes)}</td>
                  <td class="px-2 py-1 text-pve-text-secondary">{formatBytes(m.used_bytes)}</td>
                  <td class="px-2 py-1">
                    <span class="px-1 py-0.5 rounded text-2xs {m.state === 'online' ? 'bg-green-900 text-green-300' : 'bg-red-900 text-red-300'}">{m.state}</span>
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        {:else}
          <p class="text-pve-text-muted text-xs">No members in this pool</p>
        {/if}
      </div>
    {/if}

  {:else if tab === 'volumes'}
    <!-- Create Volume button -->
    <div class="flex items-center justify-between mb-3">
      <h3 class="text-xs font-semibold text-white">SAN Volumes</h3>
      <button class="pve-btn bg-quantum-700 hover:bg-quantum-600 text-white" on:click={() => showCreateVolume = !showCreateVolume}>
        + Create Volume
      </button>
    </div>

    <!-- Create Volume form -->
    {#if showCreateVolume}
      <div class="bg-gray-800 rounded p-3 mb-3 border border-pve-border">
        <div class="grid grid-cols-2 lg:grid-cols-4 gap-2 mb-2">
          <div>
            <label class="text-2xs text-pve-text-muted block mb-0.5">Name</label>
            <input type="text" bind:value={newVolName} placeholder="vol-data"
              class="w-full bg-gray-700 border border-pve-border text-pve-text-primary rounded px-2 py-1 text-xs" />
          </div>
          <div>
            <label class="text-2xs text-pve-text-muted block mb-0.5">Pool</label>
            <select bind:value={newVolPoolId}
              class="w-full bg-gray-700 border border-pve-border text-pve-text-primary rounded px-2 py-1 text-xs">
              <option value="">Select pool...</option>
              {#each pools as p}
                <option value={p.id}>{p.name}</option>
              {/each}
            </select>
          </div>
          <div>
            <label class="text-2xs text-pve-text-muted block mb-0.5">Size (GB)</label>
            <input type="number" bind:value={newVolSizeGb} min="1" max="65536"
              class="w-full bg-gray-700 border border-pve-border text-pve-text-primary rounded px-2 py-1 text-xs" />
          </div>
          <div>
            <label class="text-2xs text-pve-text-muted block mb-0.5">Replicas</label>
            <select bind:value={newVolReplicas}
              class="w-full bg-gray-700 border border-pve-border text-pve-text-primary rounded px-2 py-1 text-xs">
              <option value={1}>1 (no redundancy)</option>
              <option value={2}>2 (mirrored)</option>
              <option value={3}>3 (recommended)</option>
            </select>
          </div>
        </div>
        <div class="flex items-center gap-2">
          <button class="pve-btn bg-green-700 hover:bg-green-600 text-white"
            disabled={!newVolName.trim() || !newVolPoolId} on:click={handleCreateVolume}>Create Volume</button>
          <button class="pve-btn bg-gray-700 hover:bg-gray-600 text-pve-text-primary border border-pve-border"
            on:click={() => showCreateVolume = false}>Cancel</button>
        </div>
      </div>
    {/if}

    <!-- Attach Volume dialog -->
    {#if showAttach}
      <div class="bg-gray-800 rounded p-3 mb-3 border border-blue-800">
        <div class="flex items-center gap-2">
          <label class="text-2xs text-pve-text-muted">VM ID:</label>
          <input type="text" bind:value={attachVmId} placeholder="vm-uuid"
            class="bg-gray-700 border border-pve-border text-pve-text-primary rounded px-2 py-1 text-xs flex-1" />
          <button class="pve-btn bg-blue-700 hover:bg-blue-600 text-white"
            disabled={!attachVmId.trim()} on:click={handleAttach}>Attach</button>
          <button class="pve-btn bg-gray-700 hover:bg-gray-600 text-pve-text-primary border border-pve-border"
            on:click={() => { showAttach = false; attachVolId = ''; }}>Cancel</button>
        </div>
      </div>
    {/if}

    <div class="bg-pve-bg-card rounded border border-pve-border overflow-hidden">
      <table class="w-full">
        <thead>
          <tr class="text-left text-2xs text-pve-text-muted border-b border-pve-border bg-pve-bg-card">
            <th class="px-3 py-2 font-medium">Name</th>
            <th class="px-3 py-2 font-medium">Pool</th>
            <th class="px-3 py-2 font-medium">Size</th>
            <th class="px-3 py-2 font-medium">Replicas</th>
            <th class="px-3 py-2 font-medium">State</th>
            <th class="px-3 py-2 font-medium">Encrypted</th>
            <th class="px-3 py-2 font-medium">VM</th>
            <th class="px-3 py-2 font-medium text-right">Actions</th>
          </tr>
        </thead>
        <tbody>
          {#each volumes as vol}
            <tr class="border-b border-pve-border/50 hover:bg-pve-bg-card-hover text-xs">
              <td class="px-3 py-2 text-white font-medium">{vol.name}</td>
              <td class="px-3 py-2 text-pve-text-secondary">{poolName(vol.pool_id)}</td>
              <td class="px-3 py-2 text-pve-text-secondary">{formatBytes(vol.size_bytes)}</td>
              <td class="px-3 py-2 text-pve-text-secondary">{vol.replicas}x</td>
              <td class="px-3 py-2">
                <span class="px-1.5 py-0.5 rounded text-2xs {vol.state === 'healthy' ? 'bg-green-900 text-green-300' : vol.state === 'degraded' ? 'bg-yellow-900 text-yellow-300' : 'bg-red-900 text-red-300'}">{vol.state}</span>
              </td>
              <td class="px-3 py-2">
                <span class="text-2xs {vol.encryption_enabled ? 'text-green-400' : 'text-gray-500'}">{vol.encryption_enabled ? 'PQC' : 'No'}</span>
              </td>
              <td class="px-3 py-2 text-pve-text-muted font-mono text-2xs">{vol.vm_id ? vol.vm_id.slice(0, 8) : '-'}</td>
              <td class="px-3 py-2 text-right whitespace-nowrap">
                <button class="text-2xs text-blue-400 hover:text-blue-300 mr-1" on:click={() => viewHealth(vol.id)}>Health</button>
                {#if vol.vm_id}
                  <button class="text-2xs text-yellow-400 hover:text-yellow-300 mr-1" on:click={() => handleDetach(vol.id)}>Detach</button>
                {:else}
                  <button class="text-2xs text-green-400 hover:text-green-300 mr-1" on:click={() => { attachVolId = vol.id; showAttach = true; }}>Attach</button>
                {/if}
                <button class="text-2xs text-red-400 hover:text-red-300" on:click={() => handleDeleteVolume(vol.id, vol.name)}>Delete</button>
              </td>
            </tr>
          {:else}
            <tr><td colspan="8" class="px-3 py-6 text-center text-pve-text-muted text-xs">No SAN volumes</td></tr>
          {/each}
        </tbody>
      </table>
    </div>

  {:else if tab === 'health'}
    <h3 class="text-xs font-semibold text-white mb-3">Volume Health Dashboard</h3>

    {#if volumes.length > 0}
      <div class="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3 mb-4">
        {#each volumes as vol}
          <button
            class="bg-pve-bg-card rounded p-3 border border-pve-border hover:border-quantum-500 transition-colors text-left w-full"
            on:click={() => viewHealth(vol.id)}
          >
            <div class="flex items-center justify-between mb-2">
              <span class="text-xs text-white font-medium">{vol.name}</span>
              <span class="px-1.5 py-0.5 rounded text-2xs {vol.state === 'healthy' ? 'bg-green-900 text-green-300' : vol.state === 'degraded' ? 'bg-yellow-900 text-yellow-300' : 'bg-red-900 text-red-300'}">{vol.state}</span>
            </div>
            <div class="text-2xs text-pve-text-muted">
              {formatBytes(vol.size_bytes)} &middot; {vol.replicas}x replicas
              {#if vol.encryption_enabled}<span class="text-green-400 ml-1">PQC</span>{/if}
            </div>
          </button>
        {/each}
      </div>
    {:else}
      <p class="text-pve-text-muted text-xs">No volumes to display</p>
    {/if}

    <!-- Health detail overlay -->
    {#if showHealth && healthDetail}
      {@const vol = volumes.find(v => v.id === healthVolId)}
      <div class="bg-gray-800 rounded p-4 border border-pve-border">
        <div class="flex items-center justify-between mb-3">
          <h4 class="text-xs font-semibold text-white">Chunk Health — {vol?.name || healthVolId.slice(0, 8)}</h4>
          <button class="text-2xs text-pve-text-muted hover:text-white" on:click={() => showHealth = false}>Close</button>
        </div>
        <div class="grid grid-cols-2 lg:grid-cols-4 gap-3 mb-3">
          <div class="bg-pve-bg-card rounded p-2 border border-pve-border text-center">
            <div class="text-lg font-bold text-white">{healthDetail.total_chunks}</div>
            <div class="text-2xs text-pve-text-muted">Total Chunks</div>
          </div>
          <div class="bg-pve-bg-card rounded p-2 border border-pve-border text-center">
            <div class="text-lg font-bold text-green-400">{healthDetail.synced_chunks}</div>
            <div class="text-2xs text-pve-text-muted">Synced</div>
          </div>
          <div class="bg-pve-bg-card rounded p-2 border border-pve-border text-center">
            <div class="text-lg font-bold text-yellow-400">{healthDetail.degraded_chunks}</div>
            <div class="text-2xs text-pve-text-muted">Degraded</div>
          </div>
          <div class="bg-pve-bg-card rounded p-2 border border-pve-border text-center">
            <div class="text-lg font-bold text-red-400">{healthDetail.missing_chunks}</div>
            <div class="text-2xs text-pve-text-muted">Missing</div>
          </div>
        </div>
        <!-- Health bar -->
        {#if healthDetail.total_chunks > 0}
          <div class="w-full bg-gray-700 rounded-full h-3 overflow-hidden flex">
            <div class="h-full bg-green-500" style="width: {(healthDetail.synced_chunks / healthDetail.total_chunks) * 100}%"></div>
            <div class="h-full bg-yellow-500" style="width: {(healthDetail.degraded_chunks / healthDetail.total_chunks) * 100}%"></div>
            <div class="h-full bg-red-500" style="width: {(healthDetail.missing_chunks / healthDetail.total_chunks) * 100}%"></div>
          </div>
          <div class="flex justify-between mt-1 text-2xs text-pve-text-muted">
            <span class="text-green-400">{Math.round((healthDetail.synced_chunks / healthDetail.total_chunks) * 100)}% synced</span>
            {#if healthDetail.degraded_chunks > 0}<span class="text-yellow-400">{healthDetail.degraded_chunks} degraded</span>{/if}
            {#if healthDetail.missing_chunks > 0}<span class="text-red-400">{healthDetail.missing_chunks} missing</span>{/if}
          </div>
        {/if}
      </div>
    {/if}
  {/if}
</div>
