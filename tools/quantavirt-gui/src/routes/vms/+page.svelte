<script lang="ts">
  import { onMount } from 'svelte';
  import { listVms, createVm, startVm, stopVm, deleteVm, listHosts } from '$lib/api/client';
  import type { VmInfo, HostInfo } from '$lib/api/client';
  import StatusBadge from '$lib/components/StatusBadge.svelte';

  let vms: VmInfo[] = [];
  let hosts: HostInfo[] = [];
  let error = '';
  let showCreate = false;
  let newName = '';
  let newVcpus = 2;
  let newMemory = 2048;
  let newPqc = false;
  let createError = '';

  async function load() {
    try {
      [vms, hosts] = await Promise.all([listVms(), listHosts()]);
      error = '';
    } catch (e: any) {
      error = e.message;
    }
  }

  onMount(load);

  function hostName(id: string | null): string {
    if (!id) return '—';
    const h = hosts.find(h => h.id === id);
    return h ? h.name : id.slice(0, 8);
  }

  async function handleCreate() {
    createError = '';
    try {
      await createVm(newName, newVcpus, newMemory, newPqc);
      newName = '';
      showCreate = false;
      await load();
    } catch (e: any) {
      createError = e.message;
    }
  }

  async function handleStart(id: string) {
    try { await startVm(id); await load(); } catch (e: any) { error = e.message; }
  }
  async function handleStop(id: string) {
    try { await stopVm(id); await load(); } catch (e: any) { error = e.message; }
  }
  async function handleDelete(id: string) {
    if (!confirm('Destroy this VM?')) return;
    try { await deleteVm(id); await load(); } catch (e: any) { error = e.message; }
  }
</script>

<div class="space-y-6">
  <div class="flex items-center justify-between">
    <h1 class="text-2xl font-bold text-white">Virtual Machines</h1>
    <button on:click={() => (showCreate = !showCreate)} class="px-4 py-2 bg-quantum-600 hover:bg-quantum-500 text-white rounded-lg text-sm">
      Create VM
    </button>
  </div>

  {#if error}
    <div class="bg-red-900/50 border border-red-700 rounded-lg p-3 text-red-300 text-sm">{error}</div>
  {/if}

  {#if showCreate}
    <div class="bg-gray-800 rounded-lg p-4 space-y-3">
      <h3 class="text-white font-medium">Create Virtual Machine</h3>
      {#if createError}<p class="text-red-400 text-sm">{createError}</p>{/if}
      <div class="grid grid-cols-2 md:grid-cols-4 gap-3">
        <input bind:value={newName} placeholder="VM name" class="bg-gray-700 text-white rounded px-3 py-2 text-sm" />
        <div class="flex items-center gap-2">
          <label class="text-xs text-gray-400">vCPUs</label>
          <input bind:value={newVcpus} type="number" min="1" max="64" class="bg-gray-700 text-white rounded px-3 py-2 text-sm w-20" />
        </div>
        <div class="flex items-center gap-2">
          <label class="text-xs text-gray-400">RAM MB</label>
          <input bind:value={newMemory} type="number" min="256" step="256" class="bg-gray-700 text-white rounded px-3 py-2 text-sm w-24" />
        </div>
        <label class="flex items-center gap-2 text-sm text-gray-300">
          <input bind:checked={newPqc} type="checkbox" class="rounded" /> PQC
        </label>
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
          <th class="px-4 py-3">State</th>
          <th class="px-4 py-3">Host</th>
          <th class="px-4 py-3">vCPUs</th>
          <th class="px-4 py-3">Memory</th>
          <th class="px-4 py-3">PQC</th>
          <th class="px-4 py-3">Actions</th>
        </tr>
      </thead>
      <tbody>
        {#each vms as vm}
          <tr class="border-b border-gray-700/50 hover:bg-gray-700/30">
            <td class="px-4 py-3 text-white">{vm.name}</td>
            <td class="px-4 py-3"><StatusBadge state={vm.state} /></td>
            <td class="px-4 py-3 text-sm text-gray-400">{hostName(vm.host_id)}</td>
            <td class="px-4 py-3 text-sm text-gray-300">{vm.vcpus}</td>
            <td class="px-4 py-3 text-sm text-gray-300">{vm.memory_mb} MB</td>
            <td class="px-4 py-3 text-xs {vm.pqc_enabled ? 'text-green-400' : 'text-gray-500'}">{vm.pqc_enabled ? 'Yes' : 'No'}</td>
            <td class="px-4 py-3">
              <div class="flex gap-1">
                {#if vm.state === 'stopped'}
                  <button on:click={() => handleStart(vm.id)} class="text-xs px-2 py-1 rounded bg-green-900 text-green-300">Start</button>
                {:else if vm.state === 'running'}
                  <button on:click={() => handleStop(vm.id)} class="text-xs px-2 py-1 rounded bg-yellow-900 text-yellow-300">Stop</button>
                  <a href="/migrations?vm={vm.id}" class="text-xs px-2 py-1 rounded bg-blue-900 text-blue-300">Migrate</a>
                {/if}
                <button on:click={() => handleDelete(vm.id)} class="text-xs px-2 py-1 rounded bg-red-900 text-red-300">Delete</button>
              </div>
            </td>
          </tr>
        {:else}
          <tr><td colspan="7" class="px-4 py-8 text-center text-gray-500">No virtual machines</td></tr>
        {/each}
      </tbody>
    </table>
  </div>
</div>
