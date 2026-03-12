<script lang="ts">
  import { onMount } from 'svelte';
  import { getNetworkSummary, listMigrations, listVms, listHosts, triggerMigration } from '$lib/api/client';
  import type { NetworkSummary, MigrationInfo, VmInfo, HostInfo } from '$lib/api/client';
  import { activeTab } from '$lib/stores/navigation';

  let summary: NetworkSummary | null = null;
  let migrations: MigrationInfo[] = [];
  let vms: VmInfo[] = [];
  let hosts: HostInfo[] = [];
  let error = '';

  async function load() {
    try {
      [summary, migrations, vms, hosts] = await Promise.all([
        getNetworkSummary(),
        listMigrations(),
        listVms(),
        listHosts(),
      ]);
      error = '';
    } catch (e: any) {
      error = e.message;
    }
  }

  onMount(load);
  export function refresh() { load(); }

  function vmName(id: string): string {
    const v = vms.find(v => v.id === id);
    return v ? v.name : id.slice(0, 8);
  }
  function hostName(id: string): string {
    const h = hosts.find(h => h.id === id);
    return h ? h.name : id.slice(0, 8);
  }
  function formatTime(ts: string | null): string {
    if (!ts) return '-';
    try { return new Date(ts).toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' }); }
    catch { return ts; }
  }

  $: tab = $activeTab;

  const tabs = [
    { id: 'summary', label: 'Summary' },
    { id: 'migrations', label: 'Migrations' },
  ];
</script>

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

  {#if tab === 'summary'}
    {#if summary}
      <div class="grid grid-cols-2 gap-3">
        <div class="bg-pve-bg-card rounded p-4 border border-pve-border">
          <div class="text-2xs text-pve-text-muted uppercase tracking-wide mb-1">Hosts with Networking</div>
          <div class="text-lg font-bold text-white">{summary.hosts_with_networking}</div>
        </div>
        <div class="bg-pve-bg-card rounded p-4 border border-pve-border">
          <div class="text-2xs text-pve-text-muted uppercase tracking-wide mb-1">Status</div>
          <p class="text-xs text-pve-text-secondary mt-1">{summary.message}</p>
        </div>
      </div>
    {:else}
      <div class="text-pve-text-muted text-xs">Loading...</div>
    {/if}

  {:else if tab === 'migrations'}
    <div class="bg-pve-bg-card rounded border border-pve-border overflow-hidden">
      <table class="w-full">
        <thead>
          <tr class="text-left text-2xs text-pve-text-muted border-b border-pve-border">
            <th class="px-3 py-2 font-medium">VM</th>
            <th class="px-3 py-2 font-medium">Source</th>
            <th class="px-3 py-2 font-medium">Destination</th>
            <th class="px-3 py-2 font-medium">State</th>
            <th class="px-3 py-2 font-medium">Started</th>
            <th class="px-3 py-2 font-medium">Completed</th>
          </tr>
        </thead>
        <tbody>
          {#each migrations as mig}
            <tr class="border-b border-pve-border/50 hover:bg-pve-bg-card-hover text-xs">
              <td class="px-3 py-2 text-white">{vmName(mig.vm_id)}</td>
              <td class="px-3 py-2 text-pve-text-secondary">{hostName(mig.src_host)}</td>
              <td class="px-3 py-2 text-pve-text-secondary">{hostName(mig.dst_host)}</td>
              <td class="px-3 py-2">
                <span class="px-1.5 py-0.5 rounded text-2xs
                  {mig.state === 'completed' ? 'bg-green-900 text-green-300' :
                   mig.state === 'in_progress' ? 'bg-blue-900 text-blue-300' :
                   mig.state === 'failed' ? 'bg-red-900 text-red-300' :
                   'bg-gray-700 text-gray-300'}">{mig.state}</span>
              </td>
              <td class="px-3 py-2 text-pve-text-muted text-2xs">{formatTime(mig.started_at)}</td>
              <td class="px-3 py-2 text-pve-text-muted text-2xs">{formatTime(mig.completed_at)}</td>
            </tr>
          {:else}
            <tr><td colspan="6" class="px-3 py-6 text-center text-pve-text-muted text-xs">No migrations</td></tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}
</div>
