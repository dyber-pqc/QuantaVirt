<script lang="ts">
  import { onMount } from 'svelte';
  import { listMigrations, triggerMigration, listVms, listHosts } from '$lib/api/client';
  import type { MigrationInfo, VmInfo, HostInfo } from '$lib/api/client';
  import StatusBadge from '$lib/components/StatusBadge.svelte';

  let migrations: MigrationInfo[] = [];
  let vms: VmInfo[] = [];
  let hosts: HostInfo[] = [];
  let error = '';
  let showTrigger = false;
  let selVm = '';
  let selDst = '';

  async function load() {
    try {
      [migrations, vms, hosts] = await Promise.all([listMigrations(), listVms(), listHosts()]);
    } catch (e: any) {
      error = e.message;
    }
  }

  onMount(load);

  function vmName(id: string): string {
    const v = vms.find(v => v.id === id);
    return v ? v.name : id.slice(0, 8);
  }
  function hostName(id: string): string {
    const h = hosts.find(h => h.id === id);
    return h ? h.name : id.slice(0, 8);
  }

  $: runningVms = vms.filter(v => v.state === 'running');
  $: onlineHosts = hosts.filter(h => h.state === 'online');

  async function handleTrigger() {
    try {
      await triggerMigration(selVm, selDst);
      showTrigger = false;
      await load();
    } catch (e: any) {
      error = e.message;
    }
  }
</script>

<div class="space-y-6">
  <div class="flex items-center justify-between">
    <h1 class="text-2xl font-bold text-white">Migrations</h1>
    <button on:click={() => (showTrigger = !showTrigger)} class="px-4 py-2 bg-quantum-600 hover:bg-quantum-500 text-white rounded-lg text-sm">
      Trigger Migration
    </button>
  </div>

  {#if error}
    <div class="bg-red-900/50 border border-red-700 rounded-lg p-3 text-red-300 text-sm">{error}</div>
  {/if}

  {#if showTrigger}
    <div class="bg-gray-800 rounded-lg p-4 space-y-3">
      <h3 class="text-white font-medium">Trigger Live Migration</h3>
      <div class="grid grid-cols-2 gap-3">
        <select bind:value={selVm} class="bg-gray-700 text-white rounded px-3 py-2 text-sm">
          <option value="">Select VM...</option>
          {#each runningVms as vm}
            <option value={vm.id}>{vm.name}</option>
          {/each}
        </select>
        <select bind:value={selDst} class="bg-gray-700 text-white rounded px-3 py-2 text-sm">
          <option value="">Destination host...</option>
          {#each onlineHosts as host}
            <option value={host.id}>{host.name}</option>
          {/each}
        </select>
      </div>
      <div class="flex gap-2">
        <button on:click={handleTrigger} disabled={!selVm || !selDst} class="px-4 py-2 bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white rounded text-sm">Migrate</button>
        <button on:click={() => (showTrigger = false)} class="px-4 py-2 bg-gray-700 hover:bg-gray-600 text-white rounded text-sm">Cancel</button>
      </div>
    </div>
  {/if}

  <div class="bg-gray-800 rounded-lg overflow-hidden">
    <table class="w-full">
      <thead>
        <tr class="text-left text-gray-400 text-xs border-b border-gray-700">
          <th class="px-4 py-3">VM</th>
          <th class="px-4 py-3">Source</th>
          <th class="px-4 py-3">Destination</th>
          <th class="px-4 py-3">State</th>
          <th class="px-4 py-3">Started</th>
          <th class="px-4 py-3">Completed</th>
        </tr>
      </thead>
      <tbody>
        {#each migrations as mig}
          <tr class="border-b border-gray-700/50 hover:bg-gray-700/30">
            <td class="px-4 py-3 text-white">{vmName(mig.vm_id)}</td>
            <td class="px-4 py-3 text-sm text-gray-400">{hostName(mig.src_host)}</td>
            <td class="px-4 py-3 text-sm text-gray-400">{hostName(mig.dst_host)}</td>
            <td class="px-4 py-3"><StatusBadge state={mig.state} /></td>
            <td class="px-4 py-3 text-xs text-gray-500">{mig.started_at || ''}</td>
            <td class="px-4 py-3 text-xs text-gray-500">{mig.completed_at || ''}</td>
          </tr>
        {:else}
          <tr><td colspan="6" class="px-4 py-8 text-center text-gray-500">No migrations</td></tr>
        {/each}
      </tbody>
    </table>
  </div>
</div>
