<script lang="ts">
  import { createVm, listHosts } from '$lib/api/client';
  import type { HostInfo } from '$lib/api/client';
  import { onMount, createEventDispatcher } from 'svelte';

  const dispatch = createEventDispatcher();

  export let visible = false;

  let hosts: HostInfo[] = [];
  let name = '';
  let vcpus = 2;
  let memoryMb = 2048;
  let pqcEnabled = false;
  let isoPath = '';
  let diskSizeGb = 20;
  let bootOrder = 'cdrom';
  let error = '';

  onMount(async () => {
    try {
      hosts = await listHosts();
    } catch {}
  });

  async function handleCreate() {
    error = '';
    if (!name.trim()) {
      error = 'Name is required';
      return;
    }
    try {
      await createVm(name.trim(), vcpus, memoryMb, pqcEnabled, undefined, isoPath.trim() || undefined, diskSizeGb, bootOrder);
      name = '';
      vcpus = 2;
      memoryMb = 2048;
      pqcEnabled = false;
      isoPath = '';
      diskSizeGb = 20;
      bootOrder = 'cdrom';
      visible = false;
      dispatch('created');
    } catch (e: any) {
      error = e.message;
    }
  }

  function close() {
    visible = false;
    error = '';
  }
</script>

{#if visible}
  <!-- Backdrop -->
  <div class="fixed inset-0 bg-black/60 z-40" on:click={close} on:keydown={(e) => e.key === 'Escape' && close()} role="presentation"></div>

  <!-- Dialog -->
  <div class="fixed top-1/2 left-1/2 -translate-x-1/2 -translate-y-1/2 z-50 bg-pve-bg-card border border-pve-border rounded-lg shadow-2xl w-[400px]">
    <div class="px-4 py-3 border-b border-pve-border flex items-center justify-between">
      <h2 class="text-sm font-semibold text-white">Create Virtual Machine</h2>
      <button class="text-pve-text-muted hover:text-white text-lg leading-none" on:click={close}>&times;</button>
    </div>

    <div class="p-4 space-y-3">
      {#if error}
        <div class="bg-red-900/40 border border-red-800 rounded p-2 text-red-300 text-2xs">{error}</div>
      {/if}

      <div>
        <label class="block text-2xs text-pve-text-muted mb-0.5">VM Name</label>
        <input bind:value={name} placeholder="my-vm" class="bg-gray-800 border border-pve-border text-pve-text-primary rounded px-2 py-1.5 text-xs w-full focus:outline-none focus:ring-1 focus:ring-quantum-500" />
      </div>

      <div class="grid grid-cols-2 gap-3">
        <div>
          <label class="block text-2xs text-pve-text-muted mb-0.5">vCPUs</label>
          <input bind:value={vcpus} type="number" min="1" max="64" class="bg-gray-800 border border-pve-border text-pve-text-primary rounded px-2 py-1.5 text-xs w-full focus:outline-none focus:ring-1 focus:ring-quantum-500" />
        </div>
        <div>
          <label class="block text-2xs text-pve-text-muted mb-0.5">Memory (MB)</label>
          <input bind:value={memoryMb} type="number" min="256" step="256" class="bg-gray-800 border border-pve-border text-pve-text-primary rounded px-2 py-1.5 text-xs w-full focus:outline-none focus:ring-1 focus:ring-quantum-500" />
        </div>
      </div>

      <div>
        <label class="block text-2xs text-pve-text-muted mb-0.5">ISO Image</label>
        <input bind:value={isoPath} placeholder="/path/to/alpine.iso" class="bg-gray-800 border border-pve-border text-pve-text-primary rounded px-2 py-1.5 text-xs w-full focus:outline-none focus:ring-1 focus:ring-quantum-500" />
      </div>

      <div class="grid grid-cols-2 gap-3">
        <div>
          <label class="block text-2xs text-pve-text-muted mb-0.5">Disk Size (GB)</label>
          <input bind:value={diskSizeGb} type="number" min="1" max="10000" class="bg-gray-800 border border-pve-border text-pve-text-primary rounded px-2 py-1.5 text-xs w-full focus:outline-none focus:ring-1 focus:ring-quantum-500" />
        </div>
        <div>
          <label class="block text-2xs text-pve-text-muted mb-0.5">Boot Order</label>
          <select bind:value={bootOrder} class="bg-gray-800 border border-pve-border text-pve-text-primary rounded px-2 py-1.5 text-xs w-full focus:outline-none focus:ring-1 focus:ring-quantum-500">
            <option value="cdrom">CD-ROM first</option>
            <option value="hdd">HDD first</option>
          </select>
        </div>
      </div>

      <label class="flex items-center gap-2 text-xs text-pve-text-secondary cursor-pointer">
        <input type="checkbox" bind:checked={pqcEnabled} class="rounded border-pve-border" />
        Enable PQC (QUAC100 passthrough)
      </label>
    </div>

    <div class="px-4 py-3 border-t border-pve-border flex justify-end gap-2">
      <button class="pve-btn bg-gray-700 hover:bg-gray-600 text-pve-text-primary border border-pve-border" on:click={close}>Cancel</button>
      <button class="pve-btn bg-quantum-600 hover:bg-quantum-500 text-white" on:click={handleCreate}>Create</button>
    </div>
  </div>
{/if}
