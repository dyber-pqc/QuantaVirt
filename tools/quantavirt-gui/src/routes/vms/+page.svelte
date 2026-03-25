<script lang="ts">
  import { onMount, onDestroy } from 'svelte';
  import { listVms, createVm, startVm, stopVm, deleteVm, listHosts, cloneVm, createTemplate } from '$lib/api/client';
  import type { VmInfo, HostInfo } from '$lib/api/client';
  import StatusBadge from '$lib/components/StatusBadge.svelte';
  import VncConsole from '$lib/components/VncConsole.svelte';

  let vms: VmInfo[] = [];
  let hosts: HostInfo[] = [];
  let error = '';
  let showCreate = false;
  let consoleVm: VmInfo | null = null;
  let newName = '';
  let newVcpus = 2;
  let newMemory = 2048;
  let newPqc = false;
  let createError = '';
  let refreshTimer: ReturnType<typeof setInterval> | null = null;

  async function load() {
    try {
      [vms, hosts] = await Promise.all([listVms(), listHosts()]);
      error = '';
    } catch (e: any) {
      error = e.message;
    }
  }

  onMount(() => {
    load();
    refreshTimer = setInterval(load, 5000);
  });

  onDestroy(() => {
    if (refreshTimer) clearInterval(refreshTimer);
  });

  function hostName(id: string | null): string {
    if (!id) return '\u2014';
    const h = hosts.find(h => h.id === id);
    return h ? h.name : id.slice(0, 8);
  }

  function openCreate() {
    newName = '';
    newVcpus = 2;
    newMemory = 2048;
    newPqc = false;
    createError = '';
    showCreate = true;
  }

  async function handleCreate() {
    if (!newName.trim()) {
      createError = 'VM name is required';
      return;
    }
    createError = '';
    try {
      await createVm(newName.trim(), newVcpus, newMemory, newPqc);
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
    if (!confirm('Destroy this VM? This action cannot be undone.')) return;
    try { await deleteVm(id); await load(); } catch (e: any) { error = e.message; }
  }

  async function handleClone(vm: VmInfo) {
    const cloneName = vm.name + '-clone';
    try { await cloneVm(vm.id, cloneName); await load(); } catch (e: any) { error = e.message; }
  }

  async function handleSaveTemplate(vm: VmInfo) {
    const tplName = vm.name + '-template';
    try { await createTemplate(vm.id, tplName, `Template from ${vm.name}`); await load(); } catch (e: any) { error = e.message; }
  }
</script>

<div class="space-y-6">
  <div class="flex items-center justify-between">
    <h1 class="text-2xl font-bold text-white">Virtual Machines</h1>
    <button on:click={openCreate} class="px-4 py-2 bg-quantum-600 hover:bg-quantum-500 text-white rounded-lg text-sm transition-colors">
      + Create VM
    </button>
  </div>

  {#if error}
    <div class="bg-red-900/50 border border-red-700 rounded-lg p-3 text-red-300 text-sm">{error}</div>
  {/if}

  <!-- Create VM Modal -->
  {#if showCreate}
    <!-- svelte-ignore a11y-click-events-have-key-events a11y-no-noninteractive-element-interactions -->
    <div class="fixed inset-0 bg-black/60 flex items-center justify-center z-50" on:click|self={() => (showCreate = false)} role="dialog" aria-modal="true" aria-label="Create VM">
      <div class="bg-gray-800 rounded-lg p-6 w-full max-w-md shadow-xl border border-gray-700">
        <h3 class="text-lg text-white font-semibold mb-4">Create Virtual Machine</h3>
        {#if createError}
          <div class="bg-red-900/50 border border-red-700 rounded p-2 text-red-300 text-sm mb-3">{createError}</div>
        {/if}
        <div class="space-y-4">
          <div>
            <label for="vm-name" class="block text-sm text-gray-400 mb-1">Name</label>
            <input id="vm-name" bind:value={newName} placeholder="my-vm" class="w-full bg-gray-700 text-white rounded px-3 py-2 text-sm focus:ring-2 focus:ring-quantum-500 focus:outline-none" />
          </div>
          <div class="grid grid-cols-2 gap-4">
            <div>
              <label for="vm-vcpus" class="block text-sm text-gray-400 mb-1">vCPUs</label>
              <input id="vm-vcpus" bind:value={newVcpus} type="number" min="1" max="64" class="w-full bg-gray-700 text-white rounded px-3 py-2 text-sm focus:ring-2 focus:ring-quantum-500 focus:outline-none" />
            </div>
            <div>
              <label for="vm-memory" class="block text-sm text-gray-400 mb-1">Memory (MB)</label>
              <input id="vm-memory" bind:value={newMemory} type="number" min="256" step="256" class="w-full bg-gray-700 text-white rounded px-3 py-2 text-sm focus:ring-2 focus:ring-quantum-500 focus:outline-none" />
            </div>
          </div>
          <label class="flex items-center gap-2 text-sm text-gray-300 cursor-pointer">
            <input bind:checked={newPqc} type="checkbox" class="rounded bg-gray-700 border-gray-600 text-quantum-500 focus:ring-quantum-500" />
            Enable Post-Quantum Cryptography
          </label>
        </div>
        <div class="flex justify-end gap-3 mt-6">
          <button on:click={() => (showCreate = false)} class="px-4 py-2 bg-gray-700 hover:bg-gray-600 text-white rounded text-sm transition-colors">Cancel</button>
          <button on:click={handleCreate} class="px-4 py-2 bg-green-600 hover:bg-green-500 text-white rounded text-sm transition-colors">Create</button>
        </div>
      </div>
    </div>
  {/if}

  <!-- VM Table -->
  <div class="bg-gray-800 rounded-lg overflow-hidden">
    {#if vms.length > 0}
      <table class="w-full">
        <thead>
          <tr class="text-left text-gray-400 text-xs uppercase tracking-wider border-b border-gray-700">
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
            <tr class="border-b border-gray-700/50 hover:bg-gray-700/30 transition-colors">
              <td class="px-4 py-3 text-white font-medium">{vm.name}</td>
              <td class="px-4 py-3"><StatusBadge state={vm.state} /></td>
              <td class="px-4 py-3 text-sm text-gray-400">{hostName(vm.host_id)}</td>
              <td class="px-4 py-3 text-sm text-gray-300">{vm.vcpus}</td>
              <td class="px-4 py-3 text-sm text-gray-300">{vm.memory_mb} MB</td>
              <td class="px-4 py-3">
                <span class="text-xs {vm.pqc_enabled ? 'text-green-400' : 'text-gray-500'}">{vm.pqc_enabled ? 'Enabled' : 'Off'}</span>
              </td>
              <td class="px-4 py-3">
                <div class="flex gap-1">
                  {#if vm.state === 'stopped' || vm.state === 'created'}
                    <button on:click={() => handleStart(vm.id)} class="text-xs px-2 py-1 rounded bg-green-900/70 text-green-300 hover:bg-green-800 transition-colors">Start</button>
                  {/if}
                  {#if vm.state === 'running' || vm.state === 'paused'}
                    <button on:click={() => handleStop(vm.id)} class="text-xs px-2 py-1 rounded bg-yellow-900/70 text-yellow-300 hover:bg-yellow-800 transition-colors">Stop</button>
                  {/if}
                  {#if vm.state === 'running'}
                    <a href="/migrations?vm={vm.id}" class="text-xs px-2 py-1 rounded bg-blue-900/70 text-blue-300 hover:bg-blue-800 transition-colors">Migrate</a>
                    <button on:click={() => (consoleVm = vm)} class="text-xs px-2 py-1 rounded bg-purple-900/70 text-purple-300 hover:bg-purple-800 transition-colors">Console</button>
                  {/if}
                  <button on:click={() => handleClone(vm)} class="text-xs px-2 py-1 rounded bg-cyan-900/70 text-cyan-300 hover:bg-cyan-800 transition-colors">Clone</button>
                  {#if vm.state === 'stopped' || vm.state === 'created'}
                    <button on:click={() => handleSaveTemplate(vm)} class="text-xs px-2 py-1 rounded bg-indigo-900/70 text-indigo-300 hover:bg-indigo-800 transition-colors">Template</button>
                  {/if}
                  <button on:click={() => handleDelete(vm.id)} class="text-xs px-2 py-1 rounded bg-red-900/70 text-red-300 hover:bg-red-800 transition-colors">Delete</button>
                </div>
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    {:else}
      <div class="flex flex-col items-center justify-center py-16 px-4">
        <div class="text-gray-500 text-4xl mb-4">&#9744;</div>
        <p class="text-gray-400 text-lg mb-2">No Virtual Machines</p>
        <p class="text-gray-500 text-sm mb-6">Get started by creating your first VM.</p>
        <button on:click={openCreate} class="px-6 py-3 bg-quantum-600 hover:bg-quantum-500 text-white rounded-lg text-sm font-medium transition-colors">
          + Create your first VM
        </button>
      </div>
    {/if}
  </div>

  <!-- VNC Console Modal -->
  {#if consoleVm}
    <VncConsole vmId={consoleVm.id} vmName={consoleVm.name} onClose={() => (consoleVm = null)} />
  {/if}
</div>
