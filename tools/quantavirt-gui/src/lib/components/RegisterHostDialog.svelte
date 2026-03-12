<script lang="ts">
  import { registerHost } from '$lib/api/client';
  import { createEventDispatcher } from 'svelte';

  const dispatch = createEventDispatcher();

  export let visible = false;

  let name = '';
  let address = '';
  let vcpus = 16;
  let memoryMb = 65536;
  let pqcCapable = true;
  let error = '';

  async function handleRegister() {
    error = '';
    if (!name.trim()) { error = 'Name is required'; return; }
    if (!address.trim()) { error = 'Address is required'; return; }
    try {
      await registerHost(name.trim(), address.trim(), vcpus, memoryMb, pqcCapable);
      name = '';
      address = '';
      vcpus = 16;
      memoryMb = 65536;
      pqcCapable = true;
      visible = false;
      dispatch('registered');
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
  <div class="fixed inset-0 bg-black/60 z-40" on:click={close} on:keydown={(e) => e.key === 'Escape' && close()} role="presentation"></div>

  <div class="fixed top-1/2 left-1/2 -translate-x-1/2 -translate-y-1/2 z-50 bg-pve-bg-card border border-pve-border rounded-lg shadow-2xl w-[420px]">
    <div class="px-4 py-3 border-b border-pve-border flex items-center justify-between">
      <h2 class="text-sm font-semibold text-white">Register Host</h2>
      <button class="text-pve-text-muted hover:text-white text-lg leading-none" on:click={close}>&times;</button>
    </div>

    <div class="p-4 space-y-3">
      {#if error}
        <div class="bg-red-900/40 border border-red-800 rounded p-2 text-red-300 text-2xs">{error}</div>
      {/if}

      <div>
        <label class="block text-2xs text-pve-text-muted mb-0.5">Host Name</label>
        <input bind:value={name} placeholder="node-01" class="bg-gray-800 border border-pve-border text-pve-text-primary rounded px-2 py-1.5 text-xs w-full focus:outline-none focus:ring-1 focus:ring-quantum-500" />
      </div>
      <div>
        <label class="block text-2xs text-pve-text-muted mb-0.5">Address</label>
        <input bind:value={address} placeholder="https://10.0.1.5:8080" class="bg-gray-800 border border-pve-border text-pve-text-primary rounded px-2 py-1.5 text-xs w-full focus:outline-none focus:ring-1 focus:ring-quantum-500" />
      </div>

      <div class="grid grid-cols-2 gap-3">
        <div>
          <label class="block text-2xs text-pve-text-muted mb-0.5">vCPUs</label>
          <input bind:value={vcpus} type="number" min="1" max="256" class="bg-gray-800 border border-pve-border text-pve-text-primary rounded px-2 py-1.5 text-xs w-full focus:outline-none focus:ring-1 focus:ring-quantum-500" />
        </div>
        <div>
          <label class="block text-2xs text-pve-text-muted mb-0.5">Memory (MB)</label>
          <input bind:value={memoryMb} type="number" min="512" step="1024" class="bg-gray-800 border border-pve-border text-pve-text-primary rounded px-2 py-1.5 text-xs w-full focus:outline-none focus:ring-1 focus:ring-quantum-500" />
        </div>
      </div>

      <label class="flex items-center gap-2 text-xs text-pve-text-secondary cursor-pointer">
        <input type="checkbox" bind:checked={pqcCapable} class="rounded border-pve-border" />
        PQC Capable (QUAC100 hardware)
      </label>
    </div>

    <div class="px-4 py-3 border-t border-pve-border flex justify-end gap-2">
      <button class="pve-btn bg-gray-700 hover:bg-gray-600 text-pve-text-primary border border-pve-border" on:click={close}>Cancel</button>
      <button class="pve-btn bg-quantum-600 hover:bg-quantum-500 text-white" on:click={handleRegister}>Register</button>
    </div>
  </div>
{/if}
