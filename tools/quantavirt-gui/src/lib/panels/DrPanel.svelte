<script lang="ts">
  import { onMount } from 'svelte';
  import {
    getDrStatus, listDrPairs, createDrPair, deleteDrPair,
    drFailover, drFailback, drTestFailover
  } from '$lib/api/client';
  import type { DrStatus, DrPair, FailoverResult } from '$lib/api/client';
  import { activeTab } from '$lib/stores/navigation';

  let status: DrStatus | null = null;
  let pairs: DrPair[] = [];
  let error = '';
  let actionResult: FailoverResult | null = null;
  let acting = false;

  // New pair form
  let showNewPair = false;
  let newRemoteUrl = '';

  async function load() {
    try {
      [status, pairs] = await Promise.all([
        getDrStatus(),
        listDrPairs(),
      ]);
      error = '';
    } catch (e: any) {
      error = e.message || 'Failed to load DR data';
    }
  }

  onMount(load);
  export function refresh() { load(); }

  async function handleCreatePair() {
    try {
      await createDrPair(newRemoteUrl);
      showNewPair = false;
      newRemoteUrl = '';
      await load();
    } catch (e: any) {
      error = e.message;
    }
  }

  async function handleDeletePair(id: string) {
    try {
      await deleteDrPair(id);
      await load();
    } catch (e: any) {
      error = e.message;
    }
  }

  async function handleFailover(pairId: string, mode: string) {
    acting = true;
    actionResult = null;
    try {
      if (mode === 'test') {
        actionResult = await drTestFailover(pairId);
      } else {
        actionResult = await drFailover(pairId, mode);
      }
      await load();
    } catch (e: any) {
      error = e.message;
    }
    acting = false;
  }

  async function handleFailback(pairId: string) {
    acting = true;
    actionResult = null;
    try {
      actionResult = await drFailback(pairId);
      await load();
    } catch (e: any) {
      error = e.message;
    }
    acting = false;
  }

  function formatTime(ts: string | null): string {
    if (!ts) return 'Never';
    try {
      const d = new Date(ts);
      return d.toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
    } catch { return ts; }
  }

  function stateColor(state: string): string {
    if (state === 'paired') return 'bg-green-900 text-green-300';
    if (state === 'failover_active') return 'bg-red-900 text-red-300';
    if (state === 'syncing') return 'bg-yellow-900 text-yellow-300';
    return 'bg-gray-800 text-gray-400';
  }

  function lagColor(secs: number): string {
    if (secs > 300) return 'text-red-400';
    if (secs > 60) return 'text-yellow-400';
    return 'text-green-400';
  }

  $: tab = $activeTab;

  const tabs = [
    { id: 'summary', label: 'Overview' },
    { id: 'pairs', label: 'DR Pairs' },
    { id: 'actions', label: 'Failover' },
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

  {#if actionResult}
    <div class="bg-quantum-900/30 border border-quantum-700 rounded p-3 mb-4">
      <div class="flex items-center gap-2 mb-1">
        <span class="text-xs font-semibold text-quantum-300">Failover Result</span>
        <span class="px-1.5 py-0.5 rounded text-2xs bg-quantum-900 text-quantum-300">{actionResult.mode}</span>
      </div>
      <p class="text-2xs text-pve-text-secondary">{actionResult.message}</p>
      <div class="flex gap-4 mt-1 text-2xs text-pve-text-muted">
        <span>VMs activated: {actionResult.vms_activated}</span>
        <span>VMs failed: {actionResult.vms_failed}</span>
      </div>
    </div>
  {/if}

  {#if tab === 'summary'}
    {#if status}
      <!-- DR Overview -->
      <div class="grid grid-cols-2 lg:grid-cols-3 gap-3 mb-4">
        <div class="bg-pve-bg-card rounded p-3 border border-pve-border">
          <div class="text-2xs text-pve-text-muted uppercase tracking-wide mb-1">DR Pairs</div>
          <div class="text-lg font-bold text-white">{status.pairs_total}</div>
          <div class="text-2xs text-pve-text-muted">{status.pairs_active} active</div>
        </div>
        <div class="bg-pve-bg-card rounded p-3 border border-pve-border">
          <div class="text-2xs text-pve-text-muted uppercase tracking-wide mb-1">Protected VMs</div>
          <div class="text-lg font-bold text-quantum-400">{status.vms_protected}</div>
          <div class="text-2xs text-pve-text-muted">replicated to DR site</div>
        </div>
        <div class="bg-pve-bg-card rounded p-3 border border-pve-border">
          <div class="text-2xs text-pve-text-muted uppercase tracking-wide mb-1">Recovery Targets</div>
          <div class="text-xs mt-1">
            <div class="flex justify-between text-2xs mb-0.5">
              <span class="text-pve-text-muted">RPO</span>
              <span class="text-white">&lt; 15 min</span>
            </div>
            <div class="flex justify-between text-2xs">
              <span class="text-pve-text-muted">RTO</span>
              <span class="text-white">&lt; 5 min</span>
            </div>
          </div>
        </div>
      </div>

      <!-- DR Architecture Diagram -->
      <div class="bg-pve-bg-card rounded p-4 border border-pve-border mb-4">
        <h3 class="text-xs font-semibold text-white mb-3">Site Recovery Architecture</h3>
        <div class="text-center text-2xs text-pve-text-muted font-mono leading-relaxed">
          <div class="flex items-center justify-center gap-6">
            <div class="bg-gray-800 rounded p-3 border border-pve-border min-w-[140px]">
              <div class="text-quantum-400 font-bold mb-1">Primary Site</div>
              <div>QuantaCenter</div>
              <div class="text-green-400">Active</div>
            </div>
            <div class="flex flex-col items-center">
              <div class="text-pve-text-muted">PQC-TLS 1.3</div>
              <div class="text-quantum-400">&larr;&rarr; Replication &larr;&rarr;</div>
            </div>
            <div class="bg-gray-800 rounded p-3 border border-pve-border min-w-[140px]">
              <div class="text-quantum-400 font-bold mb-1">DR Site</div>
              <div>QuantaCenter</div>
              <div class="text-yellow-400">Standby</div>
            </div>
          </div>
        </div>
      </div>

      <!-- DR Pairs Summary -->
      {#if pairs.length > 0}
        <div class="bg-pve-bg-card rounded border border-pve-border">
          <div class="px-3 py-2 border-b border-pve-border">
            <h3 class="text-xs font-semibold text-white">DR Pairs</h3>
          </div>
          {#each pairs as pair}
            <div class="px-3 py-2 border-b border-pve-border/50 flex items-center justify-between text-xs hover:bg-pve-bg-card-hover">
              <div class="flex items-center gap-3">
                <span class="px-1.5 py-0.5 rounded text-2xs {stateColor(pair.state)}">{pair.state}</span>
                <span class="text-white font-mono text-2xs">{pair.remote_url}</span>
              </div>
              <div class="flex items-center gap-3 text-2xs">
                <span class="text-pve-text-muted">Lag: <span class="{lagColor(pair.replication_lag_secs)}">{pair.replication_lag_secs}s</span></span>
                <span class="text-pve-text-muted">Synced: {formatTime(pair.last_sync)}</span>
              </div>
            </div>
          {/each}
        </div>
      {:else}
        <div class="bg-pve-bg-card rounded p-4 border border-pve-border text-center">
          <p class="text-pve-text-muted text-xs">No DR pairs configured. Create a pair to enable disaster recovery.</p>
        </div>
      {/if}
    {:else if !error}
      <div class="text-pve-text-muted text-xs">Loading DR status...</div>
    {/if}

  {:else if tab === 'pairs'}
    <!-- DR Pair Management -->
    <div class="flex items-center justify-between mb-3">
      <h3 class="text-xs font-semibold text-white">DR Pair Management</h3>
      <button
        class="text-2xs px-3 py-1 rounded bg-quantum-700 text-white hover:bg-quantum-600"
        on:click={() => showNewPair = !showNewPair}
      >
        {showNewPair ? 'Cancel' : '+ New DR Pair'}
      </button>
    </div>

    {#if showNewPair}
      <div class="bg-pve-bg-card rounded p-4 border border-pve-border mb-4">
        <h4 class="text-xs font-semibold text-white mb-3">Create DR Pair</h4>
        <div class="flex gap-3 items-end">
          <div class="flex-1">
            <label class="block text-2xs text-pve-text-muted mb-1">Remote QuantaCenter URL</label>
            <input
              bind:value={newRemoteUrl}
              class="w-full bg-gray-800 border border-pve-border text-xs text-white rounded px-2 py-1 focus:outline-none focus:ring-1 focus:ring-quantum-500"
              placeholder="https://dr-site:8443"
            />
          </div>
          <button
            class="text-xs px-4 py-1 rounded bg-green-700 text-white hover:bg-green-600 disabled:opacity-50"
            disabled={!newRemoteUrl}
            on:click={handleCreatePair}
          >
            Create Pair
          </button>
        </div>
      </div>
    {/if}

    <div class="space-y-3">
      {#each pairs as pair}
        <div class="bg-pve-bg-card rounded border border-pve-border p-4">
          <div class="flex items-start justify-between mb-3">
            <div>
              <div class="flex items-center gap-2 mb-1">
                <span class="text-xs font-semibold text-white font-mono">{pair.remote_url}</span>
                <span class="px-1.5 py-0.5 rounded text-2xs {stateColor(pair.state)}">{pair.state}</span>
              </div>
              <span class="text-2xs text-pve-text-muted">ID: {pair.id.slice(0, 8)}</span>
            </div>
            <button
              class="text-2xs px-2 py-0.5 rounded bg-red-900/50 text-red-300 hover:bg-red-900"
              on:click={() => handleDeletePair(pair.id)}
            >
              Remove
            </button>
          </div>
          <div class="grid grid-cols-3 gap-3 text-2xs">
            <div>
              <span class="text-pve-text-muted">Replication Lag</span>
              <div class="{lagColor(pair.replication_lag_secs)} font-bold">{pair.replication_lag_secs}s</div>
            </div>
            <div>
              <span class="text-pve-text-muted">Last Sync</span>
              <div class="text-white">{formatTime(pair.last_sync)}</div>
            </div>
            <div>
              <span class="text-pve-text-muted">State</span>
              <div class="text-white">{pair.state}</div>
            </div>
          </div>
        </div>
      {:else}
        <div class="bg-pve-bg-card rounded p-4 border border-pve-border text-center">
          <p class="text-pve-text-muted text-xs">No DR pairs configured</p>
        </div>
      {/each}
    </div>

  {:else if tab === 'actions'}
    <!-- Failover Actions -->
    <div class="bg-yellow-900/20 border border-yellow-800/50 rounded p-3 mb-4">
      <p class="text-xs text-yellow-300 font-semibold mb-1">Failover Operations</p>
      <p class="text-2xs text-pve-text-muted">
        These actions affect production workloads. Planned failover gracefully migrates VMs.
        Unplanned failover activates DR copies without stopping primary VMs.
        Test failover is non-disruptive.
      </p>
    </div>

    {#each pairs as pair}
      <div class="bg-pve-bg-card rounded border border-pve-border p-4 mb-3">
        <div class="flex items-center justify-between mb-3">
          <div>
            <span class="text-xs font-semibold text-white">{pair.remote_url}</span>
            <span class="px-1.5 py-0.5 rounded text-2xs {stateColor(pair.state)} ml-2">{pair.state}</span>
          </div>
        </div>
        <div class="flex gap-3">
          <button
            class="text-2xs px-3 py-1 rounded bg-green-900/50 text-green-300 hover:bg-green-900 disabled:opacity-50"
            disabled={acting}
            on:click={() => handleFailover(pair.id, 'planned')}
          >
            Planned Failover
          </button>
          <button
            class="text-2xs px-3 py-1 rounded bg-red-900/50 text-red-300 hover:bg-red-900 disabled:opacity-50"
            disabled={acting}
            on:click={() => handleFailover(pair.id, 'unplanned')}
          >
            Unplanned Failover
          </button>
          <button
            class="text-2xs px-3 py-1 rounded bg-yellow-900/50 text-yellow-300 hover:bg-yellow-900 disabled:opacity-50"
            disabled={acting}
            on:click={() => handleFailover(pair.id, 'test')}
          >
            Test Failover
          </button>
          {#if pair.state === 'failover_active'}
            <button
              class="text-2xs px-3 py-1 rounded bg-quantum-900/50 text-quantum-300 hover:bg-quantum-900 disabled:opacity-50"
              disabled={acting}
              on:click={() => handleFailback(pair.id)}
            >
              Failback
            </button>
          {/if}
        </div>
      </div>
    {:else}
      <div class="bg-pve-bg-card rounded p-4 border border-pve-border text-center">
        <p class="text-pve-text-muted text-xs">No DR pairs configured. Create a pair first to enable failover operations.</p>
      </div>
    {/each}
  {/if}
</div>
