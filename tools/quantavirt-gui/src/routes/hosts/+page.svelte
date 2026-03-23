<script lang="ts">
  import { onMount, onDestroy } from 'svelte';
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
  let refreshTimer: ReturnType<typeof setInterval> | null = null;

  async function load() {
    try {
      hosts = await listHosts();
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

  function openRegister() {
    regName = '';
    regAddress = '';
    regVcpus = 16;
    regMemory = 65536;
    regPqc = true;
    regError = '';
    showRegister = true;
  }

  async function handleRegister() {
    if (!regName.trim()) {
      regError = 'Host name is required';
      return;
    }
    if (!regAddress.trim()) {
      regError = 'Address is required';
      return;
    }
    regError = '';
    try {
      await registerHost(regName.trim(), regAddress.trim(), regVcpus, regMemory, regPqc);
      showRegister = false;
      await load();
    } catch (e: any) {
      regError = e.message;
    }
  }

  async function handleDeregister(id: string) {
    if (!confirm('Deregister this host? VMs will need to be migrated first.')) return;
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

  function formatMemory(mb: number): string {
    if (mb >= 1024) return `${(mb / 1024).toFixed(1)} GB`;
    return `${mb} MB`;
  }
</script>

<div class="space-y-6">
  <div class="flex items-center justify-between">
    <h1 class="text-2xl font-bold text-white">Hosts</h1>
    <button
      on:click={openRegister}
      class="px-4 py-2 bg-quantum-600 hover:bg-quantum-500 text-white rounded-lg text-sm transition-colors"
    >
      + Register Host
    </button>
  </div>

  {#if error}
    <div class="bg-red-900/50 border border-red-700 rounded-lg p-3 text-red-300 text-sm">{error}</div>
  {/if}

  <!-- Register Host Modal -->
  {#if showRegister}
    <!-- svelte-ignore a11y-click-events-have-key-events a11y-no-noninteractive-element-interactions -->
    <div class="fixed inset-0 bg-black/60 flex items-center justify-center z-50" on:click|self={() => (showRegister = false)} role="dialog" aria-modal="true" aria-label="Register Host">
      <div class="bg-gray-800 rounded-lg p-6 w-full max-w-md shadow-xl border border-gray-700">
        <h3 class="text-lg text-white font-semibold mb-4">Register New Host</h3>
        {#if regError}
          <div class="bg-red-900/50 border border-red-700 rounded p-2 text-red-300 text-sm mb-3">{regError}</div>
        {/if}
        <div class="space-y-4">
          <div>
            <label for="host-name" class="block text-sm text-gray-400 mb-1">Hostname</label>
            <input id="host-name" bind:value={regName} placeholder="node-01" class="w-full bg-gray-700 text-white rounded px-3 py-2 text-sm focus:ring-2 focus:ring-quantum-500 focus:outline-none" />
          </div>
          <div>
            <label for="host-addr" class="block text-sm text-gray-400 mb-1">Address</label>
            <input id="host-addr" bind:value={regAddress} placeholder="https://192.168.1.10:8080" class="w-full bg-gray-700 text-white rounded px-3 py-2 text-sm focus:ring-2 focus:ring-quantum-500 focus:outline-none" />
          </div>
          <div class="grid grid-cols-2 gap-4">
            <div>
              <label for="host-vcpus" class="block text-sm text-gray-400 mb-1">Total vCPUs</label>
              <input id="host-vcpus" bind:value={regVcpus} type="number" min="1" max="256" class="w-full bg-gray-700 text-white rounded px-3 py-2 text-sm focus:ring-2 focus:ring-quantum-500 focus:outline-none" />
            </div>
            <div>
              <label for="host-memory" class="block text-sm text-gray-400 mb-1">Total Memory (MB)</label>
              <input id="host-memory" bind:value={regMemory} type="number" min="512" step="1024" class="w-full bg-gray-700 text-white rounded px-3 py-2 text-sm focus:ring-2 focus:ring-quantum-500 focus:outline-none" />
            </div>
          </div>
          <label class="flex items-center gap-2 text-sm text-gray-300 cursor-pointer">
            <input type="checkbox" bind:checked={regPqc} class="rounded bg-gray-700 border-gray-600 text-quantum-500 focus:ring-quantum-500" />
            PQC Capable (QUAC100 accelerator present)
          </label>
        </div>
        <div class="flex justify-end gap-3 mt-6">
          <button on:click={() => (showRegister = false)} class="px-4 py-2 bg-gray-700 hover:bg-gray-600 text-white rounded text-sm transition-colors">Cancel</button>
          <button on:click={handleRegister} class="px-4 py-2 bg-green-600 hover:bg-green-500 text-white rounded text-sm transition-colors">Register</button>
        </div>
      </div>
    </div>
  {/if}

  <!-- Hosts Table -->
  <div class="bg-gray-800 rounded-lg overflow-hidden">
    {#if hosts.length > 0}
      <table class="w-full">
        <thead>
          <tr class="text-left text-gray-400 text-xs uppercase tracking-wider border-b border-gray-700">
            <th class="px-4 py-3">Hostname</th>
            <th class="px-4 py-3">Status</th>
            <th class="px-4 py-3">vCPUs (used/total)</th>
            <th class="px-4 py-3">Memory (used/total)</th>
            <th class="px-4 py-3">PQC Capable</th>
            <th class="px-4 py-3">Version</th>
            <th class="px-4 py-3">Actions</th>
          </tr>
        </thead>
        <tbody>
          {#each hosts as host}
            <tr class="border-b border-gray-700/50 hover:bg-gray-700/30 transition-colors">
              <td class="px-4 py-3">
                <span class="text-white font-medium">{host.name}</span>
                <div class="text-xs text-gray-500">{host.address}</div>
              </td>
              <td class="px-4 py-3"><StatusBadge state={host.state} /></td>
              <td class="px-4 py-3 text-sm text-gray-300">
                <span class="text-white">{host.vcpus_used}</span> / {host.vcpus_total}
              </td>
              <td class="px-4 py-3 text-sm text-gray-300">
                <span class="text-white">{formatMemory(host.memory_used)}</span> / {formatMemory(host.memory_mb)}
              </td>
              <td class="px-4 py-3">
                <span class="text-xs {host.pqc_capable ? 'text-green-400' : 'text-gray-500'}">
                  {host.pqc_capable ? 'Yes' : 'No'}
                </span>
              </td>
              <td class="px-4 py-3 text-sm text-gray-400">{host.version || '\u2014'}</td>
              <td class="px-4 py-3">
                <div class="flex gap-1">
                  <button
                    on:click={() => toggleMaintenance(host)}
                    class="text-xs px-2 py-1 rounded transition-colors {host.state === 'maintenance' ? 'bg-green-900/70 text-green-300 hover:bg-green-800' : 'bg-yellow-900/70 text-yellow-300 hover:bg-yellow-800'}"
                  >
                    {host.state === 'maintenance' ? 'Enable' : 'Maintain'}
                  </button>
                  <button on:click={() => handleDeregister(host.id)} class="text-xs px-2 py-1 rounded bg-red-900/70 text-red-300 hover:bg-red-800 transition-colors">Remove</button>
                </div>
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    {:else}
      <div class="flex flex-col items-center justify-center py-16 px-4">
        <div class="text-gray-500 text-4xl mb-4">&#9881;</div>
        <p class="text-gray-400 text-lg mb-2">No Hosts Registered</p>
        <p class="text-gray-500 text-sm mb-6">Register a hypervisor host to start managing virtual machines.</p>
        <button on:click={openRegister} class="px-6 py-3 bg-quantum-600 hover:bg-quantum-500 text-white rounded-lg text-sm font-medium transition-colors">
          + Register your first host
        </button>
      </div>
    {/if}
  </div>
</div>
