<script lang="ts">
  import { onMount } from 'svelte';
  import { listDisks, createDisk, deleteDisk, attachDisk, detachDisk, listVms } from '$lib/api/client';
  import type { DiskInfo, VmInfo } from '$lib/api/client';
  import StatusBadge from '$lib/components/StatusBadge.svelte';

  let disks: DiskInfo[] = [];
  let vms: VmInfo[] = [];
  let error = '';
  let showCreate = false;
  let newName = '';
  let newSize = 10737418240; // 10 GB
  let newFormat = 'qcow2';

  async function load() {
    try {
      [disks, vms] = await Promise.all([listDisks(), listVms()]);
    } catch (e: any) {
      error = e.message;
    }
  }

  onMount(load);

  function formatSize(bytes: number): string {
    if (bytes >= 1073741824) return `${(bytes / 1073741824).toFixed(1)} GB`;
    if (bytes >= 1048576) return `${(bytes / 1048576).toFixed(0)} MB`;
    return `${bytes} B`;
  }

  function vmName(id: string | null): string {
    if (!id) return '—';
    const v = vms.find(v => v.id === id);
    return v ? v.name : id.slice(0, 8);
  }

  async function handleCreate() {
    try {
      await createDisk(newName, newSize, newFormat);
      newName = '';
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
</script>

<div class="space-y-6">
  <div class="flex items-center justify-between">
    <h1 class="text-2xl font-bold text-white">Storage</h1>
    <button on:click={() => (showCreate = !showCreate)} class="px-4 py-2 bg-quantum-600 hover:bg-quantum-500 text-white rounded-lg text-sm">
      Create Disk
    </button>
  </div>

  {#if error}
    <div class="bg-red-900/50 border border-red-700 rounded-lg p-3 text-red-300 text-sm">{error}</div>
  {/if}

  {#if showCreate}
    <div class="bg-gray-800 rounded-lg p-4 space-y-3">
      <h3 class="text-white font-medium">Create Disk</h3>
      <div class="grid grid-cols-3 gap-3">
        <input bind:value={newName} placeholder="Disk name" class="bg-gray-700 text-white rounded px-3 py-2 text-sm" />
        <div class="flex items-center gap-2">
          <label class="text-xs text-gray-400">Size GB</label>
          <input value={newSize / 1073741824} on:input={(e) => newSize = parseFloat(e.currentTarget.value) * 1073741824} type="number" min="1" class="bg-gray-700 text-white rounded px-3 py-2 text-sm w-20" />
        </div>
        <select bind:value={newFormat} class="bg-gray-700 text-white rounded px-3 py-2 text-sm">
          <option value="qcow2">qcow2</option>
          <option value="raw">raw</option>
        </select>
      </div>
      <div class="flex gap-2">
        <button on:click={handleCreate} class="px-4 py-2 bg-green-600 hover:bg-green-500 text-white rounded text-sm">Create</button>
        <button on:click={() => (showCreate = false)} class="px-4 py-2 bg-gray-700 hover:bg-gray-600 text-white rounded text-sm">Cancel</button>
      </div>
    </div>
  {/if}

  <div class="bg-gray-800 rounded-lg overflow-hidden">
    <table class="w-full">
      <thead>
        <tr class="text-left text-gray-400 text-xs border-b border-gray-700">
          <th class="px-4 py-3">Name</th>
          <th class="px-4 py-3">Format</th>
          <th class="px-4 py-3">Size</th>
          <th class="px-4 py-3">State</th>
          <th class="px-4 py-3">Attached To</th>
          <th class="px-4 py-3">Actions</th>
        </tr>
      </thead>
      <tbody>
        {#each disks as disk}
          <tr class="border-b border-gray-700/50 hover:bg-gray-700/30">
            <td class="px-4 py-3 text-white">{disk.name}</td>
            <td class="px-4 py-3 text-sm text-gray-400">{disk.format}</td>
            <td class="px-4 py-3 text-sm text-gray-300">{formatSize(disk.size_bytes)}</td>
            <td class="px-4 py-3"><StatusBadge state={disk.state} /></td>
            <td class="px-4 py-3 text-sm text-gray-400">{vmName(disk.vm_id)}</td>
            <td class="px-4 py-3">
              <div class="flex gap-1">
                {#if disk.state === 'attached'}
                  <button on:click={() => handleDetach(disk.id)} class="text-xs px-2 py-1 rounded bg-yellow-900 text-yellow-300">Detach</button>
                {/if}
                <button on:click={() => handleDelete(disk.id)} class="text-xs px-2 py-1 rounded bg-red-900 text-red-300">Delete</button>
              </div>
            </td>
          </tr>
        {:else}
          <tr><td colspan="6" class="px-4 py-8 text-center text-gray-500">No disks</td></tr>
        {/each}
      </tbody>
    </table>
  </div>
</div>
