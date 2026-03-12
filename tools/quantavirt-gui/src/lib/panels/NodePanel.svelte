<script lang="ts">
  import { onMount } from 'svelte';
  import { getHost, listVms, setHostMaintenance, deregisterHost } from '$lib/api/client';
  import type { HostInfo, VmInfo } from '$lib/api/client';
  import { selection, activeTab, selectNode } from '$lib/stores/navigation';

  export let hostId: string;

  let host: HostInfo | null = null;
  let vms: VmInfo[] = [];
  let error = '';

  async function load() {
    try {
      const [h, allVms] = await Promise.all([getHost(hostId), listVms()]);
      host = h;
      vms = allVms.filter(v => v.host_id === hostId);
      error = '';
    } catch (e: any) {
      error = e.message;
    }
  }

  onMount(load);
  $: if (hostId) load();

  export function refresh() { load(); }

  $: tab = $activeTab;

  $: cpuPct = host && host.vcpus_total > 0 ? Math.round((host.vcpus_used / host.vcpus_total) * 100) : 0;
  $: memPct = host && host.memory_mb > 0 ? Math.round((host.memory_used / host.memory_mb) * 100) : 0;
  $: runningVms = vms.filter(v => v.state === 'running').length;

  function barColor(pct: number): string {
    if (pct > 90) return 'red';
    if (pct > 70) return 'yellow';
    return 'green';
  }

  async function toggleMaintenance() {
    if (!host) return;
    const enable = host.state !== 'maintenance';
    try {
      await setHostMaintenance(host.id, enable);
      await load();
    } catch (e: any) {
      error = e.message;
    }
  }

  async function handleDeregister() {
    if (!host) return;
    if (!confirm(`Deregister host "${host.name}"? This will remove it from the cluster.`)) return;
    try {
      await deregisterHost(host.id);
      selectNode('datacenter', null, 'Datacenter');
    } catch (e: any) {
      error = e.message;
    }
  }

  const tabs = [
    { id: 'summary', label: 'Summary' },
    { id: 'vms', label: 'Virtual Machines' },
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

  {#if tab === 'summary' && host}
    <!-- Node Status -->
    <div class="bg-pve-bg-card rounded border border-pve-border p-4 mb-3">
      <div class="flex items-center justify-between mb-3">
        <div class="flex items-center gap-2">
          <span class="status-dot {host.state === 'online' ? 'online' : host.state === 'maintenance' ? 'maintenance' : 'offline'}"></span>
          <h3 class="text-sm font-semibold text-white">{host.name}</h3>
          <span class="px-1.5 py-0.5 rounded text-2xs font-medium {host.state === 'online' ? 'bg-green-900 text-green-300' : host.state === 'maintenance' ? 'bg-yellow-900 text-yellow-300' : 'bg-red-900 text-red-300'}">
            {host.state}
          </span>
        </div>
        <div class="flex items-center gap-2">
          <button class="pve-btn {host.state === 'maintenance' ? 'bg-green-700 hover:bg-green-600 text-white' : 'bg-yellow-700 hover:bg-yellow-600 text-white'}" on:click={toggleMaintenance}>
            {host.state === 'maintenance' ? 'Enable' : 'Maintenance'}
          </button>
          <button class="pve-btn bg-red-700 hover:bg-red-600 text-white" on:click={handleDeregister}>
            Deregister
          </button>
        </div>
      </div>

      <!-- Info grid -->
      <div class="grid grid-cols-2 gap-x-6 gap-y-2 text-xs">
        <div class="flex justify-between">
          <span class="text-pve-text-muted">Address</span>
          <span class="text-pve-text-primary font-mono text-2xs">{host.address}</span>
        </div>
        <div class="flex justify-between">
          <span class="text-pve-text-muted">Version</span>
          <span class="text-pve-text-primary">{host.version || '-'}</span>
        </div>
        <div class="flex justify-between">
          <span class="text-pve-text-muted">PQC Capable</span>
          <span class="{host.pqc_capable ? 'text-green-400' : 'text-pve-text-muted'}">{host.pqc_capable ? 'Yes' : 'No'}</span>
        </div>
        <div class="flex justify-between">
          <span class="text-pve-text-muted">Last Seen</span>
          <span class="text-pve-text-primary text-2xs">{host.last_seen || '-'}</span>
        </div>
      </div>
    </div>

    <!-- Resource gauges -->
    <div class="grid grid-cols-1 md:grid-cols-3 gap-3 mb-3">
      <div class="bg-pve-bg-card rounded border border-pve-border p-3">
        <div class="flex justify-between items-center mb-1">
          <span class="text-2xs text-pve-text-muted uppercase">CPU</span>
          <span class="text-xs text-white font-bold">{cpuPct}%</span>
        </div>
        <div class="resource-bar">
          <div class="resource-bar-fill {barColor(cpuPct)}" style="width: {cpuPct}%"></div>
        </div>
        <div class="text-2xs text-pve-text-muted mt-1">{host.vcpus_used} / {host.vcpus_total} vCPUs</div>
      </div>

      <div class="bg-pve-bg-card rounded border border-pve-border p-3">
        <div class="flex justify-between items-center mb-1">
          <span class="text-2xs text-pve-text-muted uppercase">Memory</span>
          <span class="text-xs text-white font-bold">{memPct}%</span>
        </div>
        <div class="resource-bar">
          <div class="resource-bar-fill {barColor(memPct)}" style="width: {memPct}%"></div>
        </div>
        <div class="text-2xs text-pve-text-muted mt-1">{host.memory_used} / {host.memory_mb} MB</div>
      </div>

      <div class="bg-pve-bg-card rounded border border-pve-border p-3">
        <div class="flex justify-between items-center mb-1">
          <span class="text-2xs text-pve-text-muted uppercase">VMs</span>
          <span class="text-xs text-white font-bold">{runningVms}</span>
        </div>
        <div class="resource-bar">
          <div class="resource-bar-fill blue" style="width: {vms.length > 0 ? (runningVms / vms.length) * 100 : 0}%"></div>
        </div>
        <div class="text-2xs text-pve-text-muted mt-1">{runningVms} running / {vms.length} total</div>
      </div>
    </div>

  {:else if tab === 'vms'}
    <!-- VMs table -->
    <div class="bg-pve-bg-card rounded border border-pve-border overflow-hidden">
      <table class="w-full">
        <thead>
          <tr class="text-left text-2xs text-pve-text-muted border-b border-pve-border">
            <th class="px-3 py-2 font-medium">Status</th>
            <th class="px-3 py-2 font-medium">Name</th>
            <th class="px-3 py-2 font-medium">vCPUs</th>
            <th class="px-3 py-2 font-medium">Memory</th>
            <th class="px-3 py-2 font-medium">PQC</th>
          </tr>
        </thead>
        <tbody>
          {#each vms as vm}
            <tr class="border-b border-pve-border/50 hover:bg-pve-bg-card-hover text-xs cursor-pointer"
              on:click={() => selectNode('vm', vm.id, vm.name, hostId)}
            >
              <td class="px-3 py-2"><span class="status-dot {vm.state === 'running' ? 'running' : vm.state === 'stopped' ? 'stopped' : 'offline'}"></span></td>
              <td class="px-3 py-2 text-white">{vm.name}</td>
              <td class="px-3 py-2 text-pve-text-secondary">{vm.vcpus}</td>
              <td class="px-3 py-2 text-pve-text-secondary">{vm.memory_mb} MB</td>
              <td class="px-3 py-2 text-2xs {vm.pqc_enabled ? 'text-green-400' : 'text-pve-text-muted'}">{vm.pqc_enabled ? 'Yes' : 'No'}</td>
            </tr>
          {:else}
            <tr><td colspan="5" class="px-3 py-6 text-center text-pve-text-muted text-xs">No VMs on this host</td></tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}
</div>
