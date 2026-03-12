<script lang="ts">
  import { onMount } from 'svelte';
  import { getVm, startVm, stopVm, deleteVm, listHosts, listDisks, triggerMigration } from '$lib/api/client';
  import type { VmInfo, HostInfo, DiskInfo } from '$lib/api/client';
  import { selection, activeTab, selectNode } from '$lib/stores/navigation';

  export let vmId: string;

  let vm: VmInfo | null = null;
  let hosts: HostInfo[] = [];
  let disks: DiskInfo[] = [];
  let error = '';
  let showMigrate = false;
  let migrateTarget = '';

  async function load() {
    try {
      const [v, h, d] = await Promise.all([getVm(vmId), listHosts(), listDisks()]);
      vm = v;
      hosts = h;
      disks = d.filter(disk => disk.vm_id === vmId);
      error = '';
    } catch (e: any) {
      error = e.message;
    }
  }

  onMount(load);
  $: if (vmId) load();

  export function refresh() { load(); }

  $: tab = $activeTab;

  function hostName(id: string | null): string {
    if (!id) return 'Unassigned';
    const h = hosts.find(h => h.id === id);
    return h ? h.name : id.slice(0, 8);
  }

  function formatSize(bytes: number): string {
    if (bytes >= 1073741824) return `${(bytes / 1073741824).toFixed(1)} GB`;
    if (bytes >= 1048576) return `${(bytes / 1048576).toFixed(0)} MB`;
    return `${bytes} B`;
  }

  async function handleStart() {
    if (!vm) return;
    try {
      await startVm(vm.id);
      await load();
    } catch (e: any) { error = e.message; }
  }

  async function handleStop() {
    if (!vm) return;
    try {
      await stopVm(vm.id);
      await load();
    } catch (e: any) { error = e.message; }
  }

  async function handleDelete() {
    if (!vm) return;
    if (!confirm(`Destroy VM "${vm.name}"? This cannot be undone.`)) return;
    try {
      await deleteVm(vm.id);
      selectNode('datacenter', null, 'Datacenter');
    } catch (e: any) { error = e.message; }
  }

  async function handleMigrate() {
    if (!vm || !migrateTarget) return;
    try {
      await triggerMigration(vm.id, migrateTarget);
      showMigrate = false;
      await load();
    } catch (e: any) { error = e.message; }
  }

  $: onlineHosts = hosts.filter(h => h.state === 'online' && h.id !== vm?.host_id);

  const tabs = [
    { id: 'summary', label: 'Summary' },
    { id: 'hardware', label: 'Hardware' },
    { id: 'storage', label: 'Storage' },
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

<div class="flex-1 overflow-y-auto p-4">
  {#if error}
    <div class="bg-red-900/40 border border-red-800 rounded p-3 mb-4 text-red-300 text-xs">{error}</div>
  {/if}

  {#if tab === 'summary' && vm}
    <!-- VM Status card -->
    <div class="bg-pve-bg-card rounded border border-pve-border p-4 mb-3">
      <div class="flex items-center justify-between mb-3">
        <div class="flex items-center gap-2">
          <span class="status-dot {vm.state === 'running' ? 'running' : vm.state === 'stopped' ? 'stopped' : 'offline'}"></span>
          <h3 class="text-sm font-semibold text-white">{vm.name}</h3>
          <span class="px-1.5 py-0.5 rounded text-2xs font-medium
            {vm.state === 'running' ? 'bg-green-900 text-green-300' :
             vm.state === 'stopped' ? 'bg-gray-700 text-gray-300' :
             'bg-red-900 text-red-300'}">
            {vm.state}
          </span>
        </div>
        <div class="flex items-center gap-1">
          {#if vm.state === 'stopped'}
            <button class="pve-btn bg-green-700 hover:bg-green-600 text-white" on:click={handleStart}>Start</button>
          {:else if vm.state === 'running'}
            <button class="pve-btn bg-yellow-700 hover:bg-yellow-600 text-white" on:click={handleStop}>Stop</button>
            <button class="pve-btn bg-gray-700 hover:bg-gray-600 text-pve-text-primary border border-pve-border" on:click={() => showMigrate = !showMigrate}>Migrate</button>
          {/if}
          <button class="pve-btn bg-red-700 hover:bg-red-600 text-white" on:click={handleDelete}>Delete</button>
        </div>
      </div>

      <!-- Migrate dialog -->
      {#if showMigrate}
        <div class="bg-gray-800 rounded p-3 mb-3 border border-pve-border">
          <div class="flex items-center gap-2">
            <label class="text-2xs text-pve-text-muted">Target Host:</label>
            <select bind:value={migrateTarget} class="bg-gray-700 border border-pve-border text-pve-text-primary rounded px-2 py-1 text-xs">
              <option value="">Select host...</option>
              {#each onlineHosts as host}
                <option value={host.id}>{host.name}</option>
              {/each}
            </select>
            <button class="pve-btn bg-blue-700 hover:bg-blue-600 text-white" disabled={!migrateTarget} on:click={handleMigrate}>Migrate</button>
            <button class="pve-btn bg-gray-700 hover:bg-gray-600 text-pve-text-primary border border-pve-border" on:click={() => showMigrate = false}>Cancel</button>
          </div>
        </div>
      {/if}

      <!-- Info grid -->
      <div class="grid grid-cols-2 gap-x-6 gap-y-2 text-xs">
        <div class="flex justify-between">
          <span class="text-pve-text-muted">ID</span>
          <span class="text-pve-text-primary font-mono text-2xs">{vm.id.slice(0, 12)}</span>
        </div>
        <div class="flex justify-between">
          <span class="text-pve-text-muted">Host</span>
          <span class="text-pve-text-primary">{hostName(vm.host_id)}</span>
        </div>
        <div class="flex justify-between">
          <span class="text-pve-text-muted">vCPUs</span>
          <span class="text-pve-text-primary">{vm.vcpus}</span>
        </div>
        <div class="flex justify-between">
          <span class="text-pve-text-muted">Memory</span>
          <span class="text-pve-text-primary">{vm.memory_mb} MB</span>
        </div>
        <div class="flex justify-between">
          <span class="text-pve-text-muted">PQC Enabled</span>
          <span class="{vm.pqc_enabled ? 'text-green-400' : 'text-pve-text-muted'}">{vm.pqc_enabled ? 'Yes' : 'No'}</span>
        </div>
        <div class="flex justify-between">
          <span class="text-pve-text-muted">Created</span>
          <span class="text-pve-text-primary text-2xs">{vm.created_at || '-'}</span>
        </div>
        {#if vm.started_at}
          <div class="flex justify-between">
            <span class="text-pve-text-muted">Started</span>
            <span class="text-pve-text-primary text-2xs">{vm.started_at}</span>
          </div>
        {/if}
      </div>
    </div>

  {:else if tab === 'hardware' && vm}
    <!-- Hardware config -->
    <div class="bg-pve-bg-card rounded border border-pve-border overflow-hidden">
      <table class="w-full">
        <thead>
          <tr class="text-left text-2xs text-pve-text-muted border-b border-pve-border">
            <th class="px-3 py-2 font-medium w-32">Resource</th>
            <th class="px-3 py-2 font-medium">Value</th>
          </tr>
        </thead>
        <tbody class="text-xs">
          <tr class="border-b border-pve-border/50">
            <td class="px-3 py-2 text-pve-text-muted">Processors</td>
            <td class="px-3 py-2 text-white">{vm.vcpus} vCPU{vm.vcpus > 1 ? 's' : ''}</td>
          </tr>
          <tr class="border-b border-pve-border/50">
            <td class="px-3 py-2 text-pve-text-muted">Memory</td>
            <td class="px-3 py-2 text-white">{vm.memory_mb} MB ({(vm.memory_mb / 1024).toFixed(1)} GB)</td>
          </tr>
          <tr class="border-b border-pve-border/50">
            <td class="px-3 py-2 text-pve-text-muted">PQC Crypto</td>
            <td class="px-3 py-2 text-white">{vm.pqc_enabled ? 'QUAC100 Passthrough' : 'Disabled'}</td>
          </tr>
          <tr class="border-b border-pve-border/50">
            <td class="px-3 py-2 text-pve-text-muted">Disks</td>
            <td class="px-3 py-2 text-white">{disks.length} attached</td>
          </tr>
        </tbody>
      </table>
    </div>

  {:else if tab === 'storage' && vm}
    <!-- Attached disks -->
    <div class="bg-pve-bg-card rounded border border-pve-border overflow-hidden">
      <table class="w-full">
        <thead>
          <tr class="text-left text-2xs text-pve-text-muted border-b border-pve-border">
            <th class="px-3 py-2 font-medium">Name</th>
            <th class="px-3 py-2 font-medium">Format</th>
            <th class="px-3 py-2 font-medium">Size</th>
            <th class="px-3 py-2 font-medium">State</th>
          </tr>
        </thead>
        <tbody>
          {#each disks as disk}
            <tr class="border-b border-pve-border/50 text-xs">
              <td class="px-3 py-2 text-white">{disk.name}</td>
              <td class="px-3 py-2 text-pve-text-secondary">{disk.format}</td>
              <td class="px-3 py-2 text-pve-text-secondary">{formatSize(disk.size_bytes)}</td>
              <td class="px-3 py-2">
                <span class="px-1.5 py-0.5 rounded text-2xs {disk.state === 'attached' ? 'bg-quantum-900 text-quantum-300' : 'bg-gray-700 text-gray-300'}">{disk.state}</span>
              </td>
            </tr>
          {:else}
            <tr><td colspan="4" class="px-3 py-6 text-center text-pve-text-muted text-xs">No disks attached</td></tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}
</div>
