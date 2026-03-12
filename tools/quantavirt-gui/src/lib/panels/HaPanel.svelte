<script lang="ts">
  import { onMount } from 'svelte';
  import { getHaStatus, getHaEvents, listVms, getVmHaPolicy, setVmHa, simulateFailover, listHosts } from '$lib/api/client';
  import type { HaStatus, HaEvent, VmInfo, HaPolicy, HostInfo } from '$lib/api/client';
  import { activeTab } from '$lib/stores/navigation';

  let status: HaStatus | null = null;
  let events: HaEvent[] = [];
  let vms: VmInfo[] = [];
  let hosts: HostInfo[] = [];
  let policies: Map<string, HaPolicy> = new Map();
  let error = '';
  let simulating = false;
  let simResult = '';

  async function load() {
    try {
      [status, events, vms, hosts] = await Promise.all([
        getHaStatus(),
        getHaEvents(),
        listVms(),
        listHosts(),
      ]);
      // Load HA policy for each VM
      const policyMap = new Map<string, HaPolicy>();
      for (const vm of vms) {
        try {
          const p = await getVmHaPolicy(vm.id);
          policyMap.set(vm.id, p);
        } catch {
          // VM may not have HA policy
        }
      }
      policies = policyMap;
      error = '';
    } catch (e: any) {
      error = e.message || 'Failed to load HA data';
    }
  }

  onMount(load);
  export function refresh() { load(); }

  async function toggleHa(vmId: string, currentEnabled: boolean) {
    try {
      const policy = await setVmHa(vmId, !currentEnabled);
      policies.set(vmId, policy);
      policies = policies;
      await load();
    } catch (e: any) {
      error = e.message;
    }
  }

  async function handleSimulate(hostId: string) {
    simulating = true;
    simResult = '';
    try {
      const result = await simulateFailover(hostId);
      simResult = `Simulation complete for host ${hostId}`;
    } catch (e: any) {
      simResult = `Simulation error: ${e.message}`;
    }
    simulating = false;
  }

  function formatTime(ts: string): string {
    try {
      const d = new Date(ts);
      return d.toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' });
    } catch { return ts; }
  }

  function eventTypeColor(type: string): string {
    if (type.includes('fault') || type.includes('fail')) return 'text-red-400';
    if (type.includes('recover') || type.includes('restart')) return 'text-green-400';
    if (type.includes('fence')) return 'text-yellow-400';
    return 'text-quantum-400';
  }

  $: tab = $activeTab;
  $: protectedVms = vms.filter(v => policies.get(v.id)?.enabled);

  // Group VMs by host for simulation tab
  $: vmCountByHost = vms.reduce((acc, vm) => {
    const hostId = vm.host_id || '__unassigned__';
    acc[hostId] = (acc[hostId] || 0) + 1;
    return acc;
  }, {} as Record<string, number>);

  const tabs = [
    { id: 'summary', label: 'Summary' },
    { id: 'resources', label: 'Resources' },
    { id: 'events', label: 'Events' },
    { id: 'simulate', label: 'Simulate' },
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

<!-- Content -->
<div class="flex-1 overflow-y-auto p-4">
  {#if error}
    <div class="bg-red-900/40 border border-red-800 rounded p-3 mb-4">
      <p class="text-red-300 text-xs">{error}</p>
    </div>
  {/if}

  {#if tab === 'summary'}
    {#if status}
      <!-- HA Overview Cards -->
      <div class="grid grid-cols-2 lg:grid-cols-4 gap-3 mb-4">
        <div class="bg-pve-bg-card rounded p-3 border border-pve-border">
          <div class="text-2xs text-pve-text-muted uppercase tracking-wide mb-1">HA Status</div>
          <div class="text-lg font-bold {status.enabled ? 'text-green-400' : 'text-red-400'}">
            {status.enabled ? 'Active' : 'Disabled'}
          </div>
          <div class="text-2xs text-pve-text-muted">cluster protection</div>
        </div>
        <div class="bg-pve-bg-card rounded p-3 border border-pve-border">
          <div class="text-2xs text-pve-text-muted uppercase tracking-wide mb-1">Protected Hosts</div>
          <div class="text-lg font-bold text-white">{status.hosts_protected}</div>
          <div class="text-2xs text-pve-text-muted">monitored nodes</div>
        </div>
        <div class="bg-pve-bg-card rounded p-3 border border-pve-border">
          <div class="text-2xs text-pve-text-muted uppercase tracking-wide mb-1">Protected VMs</div>
          <div class="text-lg font-bold text-white">{status.vms_protected}</div>
          <div class="text-2xs text-pve-text-muted">auto-restart enabled</div>
        </div>
        <div class="bg-pve-bg-card rounded p-3 border border-pve-border">
          <div class="text-2xs text-pve-text-muted uppercase tracking-wide mb-1">Faulted Hosts</div>
          <div class="text-lg font-bold {status.hosts_faulted > 0 ? 'text-red-400' : 'text-green-400'}">
            {status.hosts_faulted}
          </div>
          <div class="text-2xs text-pve-text-muted">{status.hosts_faulted > 0 ? 'action required' : 'all healthy'}</div>
        </div>
      </div>

      <!-- HA Configuration -->
      <div class="bg-pve-bg-card rounded p-4 border border-pve-border mb-4">
        <h3 class="text-xs font-semibold text-white mb-3">HA Configuration</h3>
        <div class="grid grid-cols-2 gap-x-6 gap-y-2 text-xs">
          <div class="flex justify-between">
            <span class="text-pve-text-muted">Heartbeat Interval</span>
            <span class="text-white">30s</span>
          </div>
          <div class="flex justify-between">
            <span class="text-pve-text-muted">Failure Threshold</span>
            <span class="text-white">3 missed</span>
          </div>
          <div class="flex justify-between">
            <span class="text-pve-text-muted">Detection Time</span>
            <span class="text-white">~90s</span>
          </div>
          <div class="flex justify-between">
            <span class="text-pve-text-muted">Fencing Method</span>
            <span class="text-white">Agent Self-Fence</span>
          </div>
        </div>
      </div>

      <!-- Recent HA Events -->
      {#if events.length > 0}
        <div class="bg-pve-bg-card rounded border border-pve-border">
          <div class="px-3 py-2 border-b border-pve-border">
            <h3 class="text-xs font-semibold text-white">Recent HA Events</h3>
          </div>
          <div class="max-h-48 overflow-y-auto">
            {#each events.slice(0, 10) as ev}
              <div class="px-3 py-1.5 border-b border-pve-border/50 flex items-center gap-2 text-2xs hover:bg-pve-bg-card-hover">
                <span class="text-pve-text-muted whitespace-nowrap w-32 flex-shrink-0">{formatTime(ev.timestamp)}</span>
                <span class="{eventTypeColor(ev.event_type)} font-medium">{ev.event_type}</span>
                <span class="text-pve-text-muted font-mono">{ev.entity_id.slice(0, 8)}</span>
                <span class="text-pve-text-muted truncate">{ev.details}</span>
              </div>
            {/each}
          </div>
        </div>
      {:else}
        <div class="bg-pve-bg-card rounded p-4 border border-pve-border text-center">
          <p class="text-pve-text-muted text-xs">No HA events recorded</p>
        </div>
      {/if}
    {:else if !error}
      <div class="text-pve-text-muted text-xs">Loading HA status...</div>
    {/if}

  {:else if tab === 'resources'}
    <!-- VM HA Protection Table -->
    <div class="bg-pve-bg-card rounded border border-pve-border overflow-hidden">
      <div class="px-3 py-2 border-b border-pve-border flex items-center justify-between">
        <h3 class="text-xs font-semibold text-white">VM HA Protection</h3>
        <span class="text-2xs text-pve-text-muted">{protectedVms.length} of {vms.length} protected</span>
      </div>
      <table class="w-full">
        <thead>
          <tr class="text-left text-2xs text-pve-text-muted border-b border-pve-border bg-pve-bg-card">
            <th class="px-3 py-2 font-medium">VM</th>
            <th class="px-3 py-2 font-medium">State</th>
            <th class="px-3 py-2 font-medium">HA Enabled</th>
            <th class="px-3 py-2 font-medium">Priority</th>
            <th class="px-3 py-2 font-medium">Restart Order</th>
            <th class="px-3 py-2 font-medium">Actions</th>
          </tr>
        </thead>
        <tbody>
          {#each vms as vm}
            {@const policy = policies.get(vm.id)}
            <tr class="border-b border-pve-border/50 hover:bg-pve-bg-card-hover text-xs">
              <td class="px-3 py-2 text-white font-medium">{vm.name}</td>
              <td class="px-3 py-2">
                <span class="status-dot {vm.state === 'running' ? 'running' : vm.state === 'stopped' ? 'stopped' : 'offline'}"></span>
                <span class="text-pve-text-secondary ml-1">{vm.state}</span>
              </td>
              <td class="px-3 py-2">
                <span class="px-1.5 py-0.5 rounded text-2xs {policy?.enabled ? 'bg-green-900 text-green-300' : 'bg-gray-800 text-gray-400'}">
                  {policy?.enabled ? 'Yes' : 'No'}
                </span>
              </td>
              <td class="px-3 py-2 text-pve-text-secondary">{policy?.priority ?? 0}</td>
              <td class="px-3 py-2 text-pve-text-secondary">{policy?.restart_order ?? 0}</td>
              <td class="px-3 py-2">
                <button
                  class="text-2xs px-2 py-0.5 rounded {policy?.enabled ? 'bg-red-900/50 text-red-300 hover:bg-red-900' : 'bg-green-900/50 text-green-300 hover:bg-green-900'}"
                  on:click={() => toggleHa(vm.id, policy?.enabled ?? false)}
                >
                  {policy?.enabled ? 'Disable' : 'Enable'}
                </button>
              </td>
            </tr>
          {:else}
            <tr><td colspan="6" class="px-3 py-6 text-center text-pve-text-muted text-xs">No VMs found</td></tr>
          {/each}
        </tbody>
      </table>
    </div>

  {:else if tab === 'events'}
    <!-- Full HA Events Log -->
    <div class="bg-pve-bg-card rounded border border-pve-border overflow-hidden">
      <table class="w-full">
        <thead>
          <tr class="text-left text-2xs text-pve-text-muted border-b border-pve-border bg-pve-bg-card">
            <th class="px-3 py-2 font-medium">Time</th>
            <th class="px-3 py-2 font-medium">Event Type</th>
            <th class="px-3 py-2 font-medium">Entity</th>
            <th class="px-3 py-2 font-medium">Details</th>
          </tr>
        </thead>
        <tbody>
          {#each events as ev}
            <tr class="border-b border-pve-border/50 hover:bg-pve-bg-card-hover text-xs">
              <td class="px-3 py-2 text-pve-text-muted whitespace-nowrap text-2xs">{formatTime(ev.timestamp)}</td>
              <td class="px-3 py-2 {eventTypeColor(ev.event_type)} font-medium">{ev.event_type}</td>
              <td class="px-3 py-2 text-pve-text-muted font-mono text-2xs">{ev.entity_id.slice(0, 8)}</td>
              <td class="px-3 py-2 text-pve-text-muted truncate max-w-md">{ev.details}</td>
            </tr>
          {:else}
            <tr><td colspan="4" class="px-3 py-6 text-center text-pve-text-muted text-xs">No HA events</td></tr>
          {/each}
        </tbody>
      </table>
    </div>

  {:else if tab === 'simulate'}
    <!-- Failover Simulation -->
    <div class="bg-pve-bg-card rounded p-4 border border-pve-border mb-4">
      <h3 class="text-xs font-semibold text-white mb-2">Failover Simulation</h3>
      <p class="text-2xs text-pve-text-muted mb-3">
        Simulate a host failure to test HA recovery. This performs a dry-run without actually
        stopping any VMs or hosts.
      </p>
      <div class="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
        {#each hosts as host}
          <div class="bg-gray-800 rounded p-3 border border-pve-border">
            <div class="flex items-center justify-between mb-2">
              <span class="text-xs text-white font-medium">{host.name}</span>
              <span class="status-dot {host.state === 'online' ? 'online' : 'offline'}"></span>
            </div>
            <div class="text-2xs text-pve-text-muted mb-2">
              {vmCountByHost[host.id] || 0} VM{(vmCountByHost[host.id] || 0) !== 1 ? 's' : ''} hosted
            </div>
            <button
              class="w-full text-2xs px-2 py-1 rounded bg-yellow-900/50 text-yellow-300 hover:bg-yellow-900 disabled:opacity-50"
              disabled={simulating}
              on:click={() => handleSimulate(host.id)}
            >
              {simulating ? 'Simulating...' : 'Simulate Failure'}
            </button>
          </div>
        {:else}
          <p class="text-pve-text-muted text-xs col-span-3">No hosts registered</p>
        {/each}
      </div>
    </div>

    {#if simResult}
      <div class="bg-pve-bg-card rounded p-3 border border-pve-border">
        <h4 class="text-xs font-semibold text-white mb-1">Simulation Result</h4>
        <p class="text-xs text-pve-text-secondary">{simResult}</p>
      </div>
    {/if}
  {/if}
</div>
