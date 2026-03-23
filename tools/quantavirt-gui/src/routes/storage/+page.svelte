<script lang="ts">
  import { onMount, onDestroy } from 'svelte';
  import { listDisks, createDisk, deleteDisk, attachDisk, detachDisk, listVms } from '$lib/api/client';
  import type { DiskInfo, VmInfo } from '$lib/api/client';
  import StatusBadge from '$lib/components/StatusBadge.svelte';

  let disks: DiskInfo[] = [];
  let vms: VmInfo[] = [];
  let error = '';
  let showCreate = false;
  let showAttach = false;
  let attachDiskId = '';
  let attachVmId = '';
  let attachError = '';
  let newName = '';
  let newSizeGb = 10;
  let newFormat = 'qcow2';
  let createError = '';
  let refreshTimer: ReturnType<typeof setInterval> | null = null;

  async function load() {
    try {
      [disks, vms] = await Promise.all([listDisks(), listVms()]);
      error = '';
    } catch (e: any) {
      error = e.message;
    }
  }

  onMount(() => {
    load();
    refreshTimer = setInterval(load, 10000);
  });

  onDestroy(() => {
    if (refreshTimer) clearInterval(refreshTimer);
  });

  function formatSize(bytes: number): string {
    if (bytes >= 1073741824) return `${(bytes / 1073741824).toFixed(1)} GB`;
    if (bytes >= 1048576) return `${(bytes / 1048576).toFixed(0)} MB`;
    return `${bytes} B`;
  }

  function vmName(id: string | null): string {
    if (!id) return '\u2014';
    const v = vms.find(v => v.id === id);
    return v ? v.name : id.slice(0, 8);
  }

  function openCreate() {
    newName = '';
    newSizeGb = 10;
    newFormat = 'qcow2';
    createError = '';
    showCreate = true;
  }

  function openAttach(diskId: string) {
    attachDiskId = diskId;
    attachVmId = vms.length > 0 ? vms[0].id : '';
    attachError = '';
    showAttach = true;
  }

  async function handleCreate() {
    if (!newName.trim()) {
      createError = 'Disk name is required';
      return;
    }
    createError = '';
    try {
      const sizeBytes = newSizeGb * 1073741824;
      await createDisk(newName.trim(), sizeBytes, newFormat);
      showCreate = false;
      await load();
    } catch (e: any) {
      createError = e.message;
    }
  }

  async function handleDelete(id: string) {
    if (!confirm('Delete this disk? This action cannot be undone.')) return;
    try { await deleteDisk(id); await load(); } catch (e: any) { error = e.message; }
  }

  async function handleDetach(id: string) {
    try { await detachDisk(id); await load(); } catch (e: any) { error = e.message; }
  }

  async function handleAttach() {
    if (!attachVmId) {
      attachError = 'Select a VM to attach to';
      return;
    }
    attachError = '';
    try {
      await attachDisk(attachDiskId, attachVmId);
      showAttach = false;
      await load();
    } catch (e: any) {
      attachError = e.message;
    }
  }
</script>

<div class="space-y-6">
  <div class="flex items-center justify-between">
    <h1 class="text-2xl font-bold text-white">Storage</h1>
    <button on:click={openCreate} class="px-4 py-2 bg-quantum-600 hover:bg-quantum-500 text-white rounded-lg text-sm transition-colors">
      + Create Disk
    </button>
  </div>

  {#if error}
    <div class="bg-red-900/50 border border-red-700 rounded-lg p-3 text-red-300 text-sm">{error}</div>
  {/if}

  <!-- Create Disk Modal -->
  {#if showCreate}
    <!-- svelte-ignore a11y-click-events-have-key-events a11y-no-noninteractive-element-interactions -->
    <div class="fixed inset-0 bg-black/60 flex items-center justify-center z-50" on:click|self={() => (showCreate = false)} role="dialog" aria-modal="true" aria-label="Create Disk">
      <div class="bg-gray-800 rounded-lg p-6 w-full max-w-md shadow-xl border border-gray-700">
        <h3 class="text-lg text-white font-semibold mb-4">Create Disk</h3>
        {#if createError}
          <div class="bg-red-900/50 border border-red-700 rounded p-2 text-red-300 text-sm mb-3">{createError}</div>
        {/if}
        <div class="space-y-4">
          <div>
            <label for="disk-name" class="block text-sm text-gray-400 mb-1">Name</label>
            <input id="disk-name" bind:value={newName} placeholder="data-disk" class="w-full bg-gray-700 text-white rounded px-3 py-2 text-sm focus:ring-2 focus:ring-quantum-500 focus:outline-none" />
          </div>
          <div class="grid grid-cols-2 gap-4">
            <div>
              <label for="disk-size" class="block text-sm text-gray-400 mb-1">Size (GB)</label>
              <input id="disk-size" bind:value={newSizeGb} type="number" min="1" class="w-full bg-gray-700 text-white rounded px-3 py-2 text-sm focus:ring-2 focus:ring-quantum-500 focus:outline-none" />
            </div>
            <div>
              <label for="disk-format" class="block text-sm text-gray-400 mb-1">Format</label>
              <select id="disk-format" bind:value={newFormat} class="w-full bg-gray-700 text-white rounded px-3 py-2 text-sm focus:ring-2 focus:ring-quantum-500 focus:outline-none">
                <option value="qcow2">qcow2</option>
                <option value="raw">raw</option>
              </select>
            </div>
          </div>
        </div>
        <div class="flex justify-end gap-3 mt-6">
          <button on:click={() => (showCreate = false)} class="px-4 py-2 bg-gray-700 hover:bg-gray-600 text-white rounded text-sm transition-colors">Cancel</button>
          <button on:click={handleCreate} class="px-4 py-2 bg-green-600 hover:bg-green-500 text-white rounded text-sm transition-colors">Create</button>
        </div>
      </div>
    </div>
  {/if}

  <!-- Attach Disk Modal -->
  {#if showAttach}
    <!-- svelte-ignore a11y-click-events-have-key-events a11y-no-noninteractive-element-interactions -->
    <div class="fixed inset-0 bg-black/60 flex items-center justify-center z-50" on:click|self={() => (showAttach = false)} role="dialog" aria-modal="true" aria-label="Attach Disk">
      <div class="bg-gray-800 rounded-lg p-6 w-full max-w-sm shadow-xl border border-gray-700">
        <h3 class="text-lg text-white font-semibold mb-4">Attach Disk to VM</h3>
        {#if attachError}
          <div class="bg-red-900/50 border border-red-700 rounded p-2 text-red-300 text-sm mb-3">{attachError}</div>
        {/if}
        <div>
          <label for="attach-vm" class="block text-sm text-gray-400 mb-1">Select VM</label>
          {#if vms.length > 0}
            <select id="attach-vm" bind:value={attachVmId} class="w-full bg-gray-700 text-white rounded px-3 py-2 text-sm focus:ring-2 focus:ring-quantum-500 focus:outline-none">
              {#each vms as vm}
                <option value={vm.id}>{vm.name} ({vm.state})</option>
              {/each}
            </select>
          {:else}
            <p class="text-gray-500 text-sm">No VMs available. Create a VM first.</p>
          {/if}
        </div>
        <div class="flex justify-end gap-3 mt-6">
          <button on:click={() => (showAttach = false)} class="px-4 py-2 bg-gray-700 hover:bg-gray-600 text-white rounded text-sm transition-colors">Cancel</button>
          <button on:click={handleAttach} disabled={vms.length === 0} class="px-4 py-2 bg-quantum-600 hover:bg-quantum-500 text-white rounded text-sm transition-colors disabled:opacity-50 disabled:cursor-not-allowed">Attach</button>
        </div>
      </div>
    </div>
  {/if}

  <!-- Disks Table -->
  <div class="bg-gray-800 rounded-lg overflow-hidden">
    {#if disks.length > 0}
      <table class="w-full">
        <thead>
          <tr class="text-left text-gray-400 text-xs uppercase tracking-wider border-b border-gray-700">
            <th class="px-4 py-3">Name</th>
            <th class="px-4 py-3">Size</th>
            <th class="px-4 py-3">Format</th>
            <th class="px-4 py-3">State</th>
            <th class="px-4 py-3">VM</th>
            <th class="px-4 py-3">Actions</th>
          </tr>
        </thead>
        <tbody>
          {#each disks as disk}
            <tr class="border-b border-gray-700/50 hover:bg-gray-700/30 transition-colors">
              <td class="px-4 py-3 text-white font-medium">{disk.name}</td>
              <td class="px-4 py-3 text-sm text-gray-300">{formatSize(disk.size_bytes)}</td>
              <td class="px-4 py-3 text-sm text-gray-400">{disk.format}</td>
              <td class="px-4 py-3"><StatusBadge state={disk.state} /></td>
              <td class="px-4 py-3 text-sm text-gray-400">{vmName(disk.vm_id)}</td>
              <td class="px-4 py-3">
                <div class="flex gap-1">
                  {#if disk.state === 'detached' || disk.state === 'available'}
                    <button on:click={() => openAttach(disk.id)} class="text-xs px-2 py-1 rounded bg-quantum-900/70 text-quantum-300 hover:bg-quantum-800 transition-colors">Attach</button>
                  {/if}
                  {#if disk.state === 'attached'}
                    <button on:click={() => handleDetach(disk.id)} class="text-xs px-2 py-1 rounded bg-yellow-900/70 text-yellow-300 hover:bg-yellow-800 transition-colors">Detach</button>
                  {/if}
                  <button on:click={() => handleDelete(disk.id)} class="text-xs px-2 py-1 rounded bg-red-900/70 text-red-300 hover:bg-red-800 transition-colors">Delete</button>
                </div>
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    {:else}
      <div class="flex flex-col items-center justify-center py-16 px-4">
        <div class="text-gray-500 text-4xl mb-4">&#128190;</div>
        <p class="text-gray-400 text-lg mb-2">No Disks</p>
        <p class="text-gray-500 text-sm mb-6">Create a virtual disk to attach to your VMs.</p>
        <button on:click={openCreate} class="px-6 py-3 bg-quantum-600 hover:bg-quantum-500 text-white rounded-lg text-sm font-medium transition-colors">
          + Create your first disk
        </button>
      </div>
    {/if}
  </div>
</div>
