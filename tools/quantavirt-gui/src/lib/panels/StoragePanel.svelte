<script lang="ts">
  import { onMount } from 'svelte';
  import { listDisks, createDisk, deleteDisk, detachDisk, listVms } from '$lib/api/client';
  import type { DiskInfo, VmInfo } from '$lib/api/client';
  import { activeTab } from '$lib/stores/navigation';

  let disks: DiskInfo[] = [];
  let vms: VmInfo[] = [];
  let error = '';
  let showCreate = false;
  let newName = '';
  let newSizeGb = 10;
  let newFormat = 'qcow2';

  async function load() {
    try {
      [disks, vms] = await Promise.all([listDisks(), listVms()]);
      error = '';
    } catch (e: any) {
      error = e.message;
    }
  }

  onMount(load);
  export function refresh() { load(); }

  export function openCreate() { showCreate = true; }

  function formatSize(bytes: number): string {
    if (bytes >= 1073741824) return `${(bytes / 1073741824).toFixed(1)} GB`;
    if (bytes >= 1048576) return `${(bytes / 1048576).toFixed(0)} MB`;
    return `${bytes} B`;
  }

  function vmName(id: string | null): string {
    if (!id) return '-';
    const v = vms.find(v => v.id === id);
    return v ? v.name : id.slice(0, 8);
  }

  async function handleCreate() {
    try {
      await createDisk(newName, newSizeGb * 1073741824, newFormat);
      newName = '';
      newSizeGb = 10;
      showCreate = false;
      await load();
    } catch (e: any) { error = e.message; }
  }

  async function handleDelete(id: string) {
    if (!confirm('Delete this disk?')) return;
    try { await deleteDisk(id); await load(); } catch (e: any) { error = e.message; }
  }

  async function handleDetach(id: string) {
    try { await detachDisk(id); await load(); } catch (e: any) { error = e.message; }
  }

  $: tab = $activeTab;
  $: totalSize = disks.reduce((sum, d) => sum + d.size_bytes, 0);

  const tabs = [
    { id: 'summary', label: 'Summary' },
    { id: 'disks', label: 'Disks' },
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

  <!-- Create form -->
  {#if showCreate}
    <div class="bg-pve-bg-card rounded border border-pve-border p-3 mb-3">
      <h3 class="text-xs font-semibold text-white mb-2">Create Disk</h3>
      <div class="flex items-end gap-2">
        <div>
          <label class="block text-2xs text-pve-text-muted mb-0.5">Name</label>
          <input bind:value={newName} placeholder="disk-name" class="bg-gray-800 border border-pve-border text-pve-text-primary rounded px-2 py-1 text-xs w-40 focus:outline-none focus:ring-1 focus:ring-quantum-500" />
        </div>
        <div>
          <label class="block text-2xs text-pve-text-muted mb-0.5">Size (GB)</label>
          <input bind:value={newSizeGb} type="number" min="1" class="bg-gray-800 border border-pve-border text-pve-text-primary rounded px-2 py-1 text-xs w-20 focus:outline-none focus:ring-1 focus:ring-quantum-500" />
        </div>
        <div>
          <label class="block text-2xs text-pve-text-muted mb-0.5">Format</label>
          <select bind:value={newFormat} class="bg-gray-800 border border-pve-border text-pve-text-primary rounded px-2 py-1 text-xs focus:outline-none focus:ring-1 focus:ring-quantum-500">
            <option value="qcow2">qcow2</option>
            <option value="raw">raw</option>
          </select>
        </div>
        <button class="pve-btn bg-green-700 hover:bg-green-600 text-white" on:click={handleCreate}>Create</button>
        <button class="pve-btn bg-gray-700 hover:bg-gray-600 text-pve-text-primary border border-pve-border" on:click={() => showCreate = false}>Cancel</button>
      </div>
    </div>
  {/if}

  {#if tab === 'summary'}
    <div class="grid grid-cols-2 lg:grid-cols-3 gap-3 mb-3">
      <div class="bg-pve-bg-card rounded p-3 border border-pve-border">
        <div class="text-2xs text-pve-text-muted uppercase tracking-wide mb-1">Total Disks</div>
        <div class="text-lg font-bold text-white">{disks.length}</div>
      </div>
      <div class="bg-pve-bg-card rounded p-3 border border-pve-border">
        <div class="text-2xs text-pve-text-muted uppercase tracking-wide mb-1">Total Size</div>
        <div class="text-lg font-bold text-white">{formatSize(totalSize)}</div>
      </div>
      <div class="bg-pve-bg-card rounded p-3 border border-pve-border">
        <div class="text-2xs text-pve-text-muted uppercase tracking-wide mb-1">Attached</div>
        <div class="text-lg font-bold text-white">{disks.filter(d => d.state === 'attached').length}</div>
      </div>
    </div>

  {:else if tab === 'disks'}
    <div class="bg-pve-bg-card rounded border border-pve-border overflow-hidden">
      <table class="w-full">
        <thead>
          <tr class="text-left text-2xs text-pve-text-muted border-b border-pve-border">
            <th class="px-3 py-2 font-medium">Name</th>
            <th class="px-3 py-2 font-medium">Format</th>
            <th class="px-3 py-2 font-medium">Size</th>
            <th class="px-3 py-2 font-medium">State</th>
            <th class="px-3 py-2 font-medium">VM</th>
            <th class="px-3 py-2 font-medium">Actions</th>
          </tr>
        </thead>
        <tbody>
          {#each disks as disk}
            <tr class="border-b border-pve-border/50 hover:bg-pve-bg-card-hover text-xs">
              <td class="px-3 py-2 text-white">{disk.name}</td>
              <td class="px-3 py-2 text-pve-text-muted font-mono text-2xs">{disk.format}</td>
              <td class="px-3 py-2 text-pve-text-secondary">{formatSize(disk.size_bytes)}</td>
              <td class="px-3 py-2">
                <span class="px-1.5 py-0.5 rounded text-2xs {disk.state === 'attached' ? 'bg-quantum-900 text-quantum-300' : 'bg-gray-700 text-gray-300'}">{disk.state}</span>
              </td>
              <td class="px-3 py-2 text-pve-text-muted">{vmName(disk.vm_id)}</td>
              <td class="px-3 py-2">
                <div class="flex gap-1">
                  {#if disk.state === 'attached'}
                    <button class="pve-btn bg-yellow-700 hover:bg-yellow-600 text-white" on:click={() => handleDetach(disk.id)}>Detach</button>
                  {/if}
                  <button class="pve-btn bg-red-700 hover:bg-red-600 text-white" on:click={() => handleDelete(disk.id)}>Delete</button>
                </div>
              </td>
            </tr>
          {:else}
            <tr><td colspan="6" class="px-3 py-6 text-center text-pve-text-muted text-xs">No disks</td></tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}
</div>
