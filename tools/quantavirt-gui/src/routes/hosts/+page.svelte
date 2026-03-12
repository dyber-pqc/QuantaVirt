<script lang="ts">
  import { onMount } from 'svelte';
  import { listHosts, registerHost, deregisterHost, setHostMaintenance } from '$lib/api/client';
  import type { HostInfo } from '$lib/api/client';
  import StatusBadge from '$lib/components/StatusBadge.svelte';

  let hosts: HostInfo[] = [];
  let error = '';
  let showRegister = false;
  let regName = '';
  let regAddress = '';
  let regVcpus = 16;
  let regMemory = 65536;
  let regPqc = true;
  let regError = '';

  async function load() {
    try {
      hosts = await listHosts();
      error = '';
    } catch (e: any) {
      error = e.message;
    }
  }

  onMount(load);

  async function handleRegister() {
    regError = '';
    try {
      await registerHost(regName, regAddress, regVcpus, regMemory, regPqc);
      regName = '';
      regAddress = '';
      regVcpus = 16;
      regMemory = 65536;
      regPqc = true;
      showRegister = false;
      await load();
    } catch (e: any) {
      regError = e.message;
    }
  }

  async function handleDeregister(id: string) {
    if (!confirm('Deregister this host?')) return;
    try {
      await deregisterHost(id);
      error = '';
      await load();
    } catch (e: any) {
      error = e.message;
    }
  }

  async function toggleMaintenance(host: HostInfo) {
    const enable = host.state !== 'maintenance';
    try {
      await setHostMaintenance(host.id, enable);
      error = '';
      await load();
    } catch (e: any) {
      error = e.message;
    }
  }
</script>

<div class="space-y-6">
  <div class="flex items-center justify-between">
    <h1 class="text-2xl font-bold text-white">Hosts</h1>
    <button
      on:click={() => (showRegister = !showRegister)}
      class="px-4 py-2 bg-quantum-600 hover:bg-quantum-500 text-white rounded-lg text-sm transition-colors"
    >
      Register Host
    </button>
  </div>

  {#if error}
    <div class="bg-red-900/50 border border-red-700 rounded-lg p-3 text-red-300 text-sm">{error}</div>
  {/if}

  {#if showRegister}
    <div class="bg-gray-800 rounded-lg p-4 space-y-3">
      <h3 class="text-white font-medium">Register New Host</h3>
      {#if regError}
        <p class="text-red-400 text-sm">{regError}</p>
      {/if}
      <div class="grid grid-cols-2 gap-3">
        <input bind:value={regName} placeholder="Host name" class="bg-gray-700 text-white rounded px-3 py-2 text-sm" />
        <input bind:value={regAddress} placeholder="https://host:8080" class="bg-gray-700 text-white rounded px-3 py-2 text-sm" />
      </div>
      <div class="flex items-center gap-4">
        <div class="flex items-center gap-2">
          <label for="reg-vcpus" class="text-xs text-gray-400">vCPUs</label>
          <input id="reg-vcpus" bind:value={regVcpus} type="number" min="1" max="256" class="bg-gray-700 text-white rounded px-3 py-2 text-sm w-20" />
        </div>
        <div class="flex items-center gap-2">
          <label for="reg-memory" class="text-xs text-gray-400">Memory MB</label>
          <input id="reg-memory" bind:value={regMemory} type="number" min="512" step="1024" class="bg-gray-700 text-white rounded px-3 py-2 text-sm w-28" />
        </div>
        <label class="flex items-center gap-2 text-sm text-gray-300">
          <input type="checkbox" bind:checked={regPqc} class="rounded" />
          PQC Capable
        </label>
      </div>
      <div class="flex gap-2">
        <button on:click={handleRegister} class="px-4 py-2 bg-green-600 hover:bg-green-500 text-white rounded text-sm">Register</button>
        <button on:click={() => (showRegister = false)} class="px-4 py-2 bg-gray-700 hover:bg-gray-600 text-white rounded text-sm">Cancel</button>
      </div>
    </div>
  {/if}

  <div class="bg-gray-800 rounded-lg overflow-hidden">
    <table class="w-full">
      <thead>
        <tr class="text-left text-gray-400 text-xs border-b border-gray-700">
          <th class="px-4 py-3">Name</th>
          <th class="px-4 py-3">State</th>
          <th class="px-4 py-3">vCPUs</th>
          <th class="px-4 py-3">Memory</th>
          <th class="px-4 py-3">PQC</th>
          <th class="px-4 py-3">Version</th>
          <th class="px-4 py-3">Actions</th>
        </tr>
      </thead>
      <tbody>
        {#each hosts as host}
          <tr class="border-b border-gray-700/50 hover:bg-gray-700/30">
            <td class="px-4 py-3">
              <span class="text-white">{host.name}</span>
              <div class="text-xs text-gray-500">{host.address}</div>
            </td>
            <td class="px-4 py-3"><StatusBadge state={host.state} /></td>
            <td class="px-4 py-3 text-sm text-gray-300">{host.vcpus_used} / {host.vcpus_total}</td>
            <td class="px-4 py-3 text-sm text-gray-300">{host.memory_used} / {host.memory_mb} MB</td>
            <td class="px-4 py-3">
              <span class="text-xs {host.pqc_capable ? 'text-green-400' : 'text-gray-500'}">
                {host.pqc_capable ? 'Yes' : 'No'}
              </span>
            </td>
            <td class="px-4 py-3 text-sm text-gray-400">{host.version || '—'}</td>
            <td class="px-4 py-3">
              <div class="flex gap-2">
                <button
                  on:click={() => toggleMaintenance(host)}
                  class="text-xs px-2 py-1 rounded {host.state === 'maintenance' ? 'bg-green-900 text-green-300' : 'bg-yellow-900 text-yellow-300'}"
                >
                  {host.state === 'maintenance' ? 'Enable' : 'Maintain'}
                </button>
                <button on:click={() => handleDeregister(host.id)} class="text-xs px-2 py-1 rounded bg-red-900 text-red-300">Remove</button>
              </div>
            </td>
          </tr>
        {:else}
          <tr><td colspan="7" class="px-4 py-8 text-center text-gray-500">No hosts registered</td></tr>
        {/each}
      </tbody>
    </table>
  </div>
</div>
