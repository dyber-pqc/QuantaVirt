<script lang="ts">
  import { onMount } from 'svelte';
  import {
    getDrsStatus, updateDrsConfig, getDrsRecommendations, approveDrsRecommendation, runDrs
  } from '$lib/api/client';
  import type { DrsConfig, DrsRecommendation } from '$lib/api/client';
  import { activeTab } from '$lib/stores/navigation';

  let config: DrsConfig | null = null;
  let recommendations: DrsRecommendation[] = [];
  let error = '';
  let running = false;
  let runResult = '';

  // Config edit form
  let editMode = '';
  let editThreshold = 1.0;
  let editMaxMigrations = 2;
  let editInterval = 300;
  let editEnabled = false;

  async function load() {
    try {
      [config, recommendations] = await Promise.all([
        getDrsStatus(),
        getDrsRecommendations(),
      ]);
      if (config) {
        editMode = config.mode;
        editThreshold = config.threshold;
        editMaxMigrations = config.max_migrations_per_cycle;
        editInterval = config.interval_secs;
        editEnabled = config.enabled;
      }
      error = '';
    } catch (e: any) {
      error = e.message || 'Failed to load DRS data';
    }
  }

  onMount(load);
  export function refresh() { load(); }

  async function saveConfig() {
    try {
      config = await updateDrsConfig({
        mode: editMode,
        threshold: editThreshold,
        max_migrations_per_cycle: editMaxMigrations,
        interval_secs: editInterval,
        enabled: editEnabled,
      });
      error = '';
    } catch (e: any) {
      error = e.message;
    }
  }

  async function handleApprove(id: string) {
    try {
      await approveDrsRecommendation(id);
      await load();
    } catch (e: any) {
      error = e.message;
    }
  }

  async function handleRunDrs() {
    running = true;
    runResult = '';
    try {
      await runDrs();
      runResult = 'DRS evaluation completed';
      await load();
    } catch (e: any) {
      runResult = `DRS run failed: ${e.message}`;
    }
    running = false;
  }

  function modeLabel(mode: string): string {
    switch (mode) {
      case 'manual': return 'Manual';
      case 'semi_auto': return 'Semi-Automatic';
      case 'fully_auto': return 'Fully Automatic';
      case 'disabled': return 'Disabled';
      default: return mode;
    }
  }

  function modeColor(mode: string): string {
    if (mode === 'fully_auto') return 'text-green-400';
    if (mode === 'semi_auto') return 'text-yellow-400';
    if (mode === 'disabled') return 'text-red-400';
    return 'text-quantum-400';
  }

  function stateColor(state: string): string {
    if (state === 'pending') return 'bg-yellow-900 text-yellow-300';
    if (state === 'approved' || state === 'applied') return 'bg-green-900 text-green-300';
    if (state === 'rejected') return 'bg-red-900 text-red-300';
    return 'bg-gray-800 text-gray-400';
  }

  $: tab = $activeTab;
  $: pendingCount = recommendations.filter(r => r.state === 'pending').length;

  const tabs = [
    { id: 'summary', label: 'Status' },
    { id: 'recommendations', label: 'Recommendations' },
    { id: 'config', label: 'Configuration' },
  ];
</script>

<!-- Tab bar -->
<div class="tab-bar flex-shrink-0">
  {#each tabs as t}
    <button class="tab-item" class:active={tab === t.id} on:click={() => activeTab.set(t.id)}>
      {t.label}
      {#if t.id === 'recommendations' && pendingCount > 0}
        <span class="ml-1 px-1 py-0 bg-yellow-600 text-white rounded-full text-2xs">{pendingCount}</span>
      {/if}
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
    {#if config}
      <!-- DRS Overview -->
      <div class="grid grid-cols-2 lg:grid-cols-4 gap-3 mb-4">
        <div class="bg-pve-bg-card rounded p-3 border border-pve-border">
          <div class="text-2xs text-pve-text-muted uppercase tracking-wide mb-1">DRS Status</div>
          <div class="text-lg font-bold {config.enabled ? 'text-green-400' : 'text-red-400'}">
            {config.enabled ? 'Active' : 'Disabled'}
          </div>
        </div>
        <div class="bg-pve-bg-card rounded p-3 border border-pve-border">
          <div class="text-2xs text-pve-text-muted uppercase tracking-wide mb-1">Mode</div>
          <div class="text-sm font-bold {modeColor(config.mode)}">{modeLabel(config.mode)}</div>
        </div>
        <div class="bg-pve-bg-card rounded p-3 border border-pve-border">
          <div class="text-2xs text-pve-text-muted uppercase tracking-wide mb-1">Pending</div>
          <div class="text-lg font-bold text-white">{pendingCount}</div>
          <div class="text-2xs text-pve-text-muted">recommendations</div>
        </div>
        <div class="bg-pve-bg-card rounded p-3 border border-pve-border">
          <div class="text-2xs text-pve-text-muted uppercase tracking-wide mb-1">Interval</div>
          <div class="text-lg font-bold text-white">{config.interval_secs}s</div>
          <div class="text-2xs text-pve-text-muted">evaluation cycle</div>
        </div>
      </div>

      <!-- Quick Actions -->
      <div class="bg-pve-bg-card rounded p-4 border border-pve-border mb-4">
        <h3 class="text-xs font-semibold text-white mb-3">Quick Actions</h3>
        <div class="flex gap-3">
          <button
            class="text-xs px-4 py-1.5 rounded bg-quantum-700 text-white hover:bg-quantum-600 disabled:opacity-50"
            disabled={running}
            on:click={handleRunDrs}
          >
            {running ? 'Running...' : 'Run DRS Now'}
          </button>
        </div>
        {#if runResult}
          <p class="text-2xs text-pve-text-muted mt-2">{runResult}</p>
        {/if}
      </div>

      <!-- DRS Configuration Summary -->
      <div class="bg-pve-bg-card rounded p-4 border border-pve-border">
        <h3 class="text-xs font-semibold text-white mb-3">Current Configuration</h3>
        <div class="grid grid-cols-2 gap-x-6 gap-y-2 text-xs">
          <div class="flex justify-between">
            <span class="text-pve-text-muted">Mode</span>
            <span class="{modeColor(config.mode)}">{modeLabel(config.mode)}</span>
          </div>
          <div class="flex justify-between">
            <span class="text-pve-text-muted">Threshold</span>
            <span class="text-white">{config.threshold} StdDev</span>
          </div>
          <div class="flex justify-between">
            <span class="text-pve-text-muted">Max Migrations/Cycle</span>
            <span class="text-white">{config.max_migrations_per_cycle}</span>
          </div>
          <div class="flex justify-between">
            <span class="text-pve-text-muted">Evaluation Interval</span>
            <span class="text-white">{config.interval_secs}s</span>
          </div>
        </div>
      </div>
    {:else if !error}
      <div class="text-pve-text-muted text-xs">Loading DRS status...</div>
    {/if}

  {:else if tab === 'recommendations'}
    <!-- DRS Recommendations -->
    <div class="flex items-center justify-between mb-3">
      <h3 class="text-xs font-semibold text-white">Migration Recommendations</h3>
      <button
        class="text-2xs px-3 py-1 rounded bg-quantum-700 text-white hover:bg-quantum-600 disabled:opacity-50"
        disabled={running}
        on:click={handleRunDrs}
      >
        Refresh DRS
      </button>
    </div>

    <div class="bg-pve-bg-card rounded border border-pve-border overflow-hidden">
      <table class="w-full">
        <thead>
          <tr class="text-left text-2xs text-pve-text-muted border-b border-pve-border bg-pve-bg-card">
            <th class="px-3 py-2 font-medium">VM</th>
            <th class="px-3 py-2 font-medium">Source Host</th>
            <th class="px-3 py-2 font-medium">Target Host</th>
            <th class="px-3 py-2 font-medium">Benefit</th>
            <th class="px-3 py-2 font-medium">Reason</th>
            <th class="px-3 py-2 font-medium">State</th>
            <th class="px-3 py-2 font-medium">Actions</th>
          </tr>
        </thead>
        <tbody>
          {#each recommendations as rec}
            <tr class="border-b border-pve-border/50 hover:bg-pve-bg-card-hover text-xs">
              <td class="px-3 py-2 text-white font-mono text-2xs">{rec.vm_id.slice(0, 8)}</td>
              <td class="px-3 py-2 text-pve-text-muted font-mono text-2xs">{rec.src_host_id.slice(0, 8)}</td>
              <td class="px-3 py-2 text-pve-text-muted font-mono text-2xs">{rec.dst_host_id.slice(0, 8)}</td>
              <td class="px-3 py-2 text-quantum-400">{(rec.benefit * 100).toFixed(1)}%</td>
              <td class="px-3 py-2 text-pve-text-muted truncate max-w-xs">{rec.reason || '-'}</td>
              <td class="px-3 py-2">
                <span class="px-1.5 py-0.5 rounded text-2xs {stateColor(rec.state)}">{rec.state}</span>
              </td>
              <td class="px-3 py-2">
                {#if rec.state === 'pending'}
                  <button
                    class="text-2xs px-2 py-0.5 rounded bg-green-900/50 text-green-300 hover:bg-green-900"
                    on:click={() => handleApprove(rec.id)}
                  >
                    Approve
                  </button>
                {:else}
                  <span class="text-2xs text-pve-text-muted">-</span>
                {/if}
              </td>
            </tr>
          {:else}
            <tr><td colspan="7" class="px-3 py-6 text-center text-pve-text-muted text-xs">No recommendations</td></tr>
          {/each}
        </tbody>
      </table>
    </div>

  {:else if tab === 'config'}
    <!-- DRS Configuration Editor -->
    <div class="bg-pve-bg-card rounded p-4 border border-pve-border">
      <h3 class="text-xs font-semibold text-white mb-4">DRS Configuration</h3>
      <div class="grid grid-cols-2 gap-4">
        <div>
          <label class="block text-2xs text-pve-text-muted mb-1">Mode</label>
          <select bind:value={editMode} class="w-full bg-gray-800 border border-pve-border text-xs text-white rounded px-2 py-1 focus:outline-none focus:ring-1 focus:ring-quantum-500">
            <option value="disabled">Disabled</option>
            <option value="manual">Manual</option>
            <option value="semi_auto">Semi-Automatic</option>
            <option value="fully_auto">Fully Automatic</option>
          </select>
          <p class="text-2xs text-pve-text-muted mt-1">
            {#if editMode === 'manual'}Generates recommendations only, admin approves
            {:else if editMode === 'semi_auto'}Auto-migrates if benefit exceeds threshold
            {:else if editMode === 'fully_auto'}Auto-migrates, alerts on failures only
            {:else}No DRS evaluation
            {/if}
          </p>
        </div>
        <div>
          <label class="block text-2xs text-pve-text-muted mb-1">Imbalance Threshold (StdDev)</label>
          <input bind:value={editThreshold} type="number" step="0.1" min="0.1" max="3.0" class="w-full bg-gray-800 border border-pve-border text-xs text-white rounded px-2 py-1 focus:outline-none focus:ring-1 focus:ring-quantum-500" />
          <p class="text-2xs text-pve-text-muted mt-1">Hosts beyond this threshold are considered imbalanced</p>
        </div>
        <div>
          <label class="block text-2xs text-pve-text-muted mb-1">Max Migrations Per Cycle</label>
          <input bind:value={editMaxMigrations} type="number" min="1" max="10" class="w-full bg-gray-800 border border-pve-border text-xs text-white rounded px-2 py-1 focus:outline-none focus:ring-1 focus:ring-quantum-500" />
        </div>
        <div>
          <label class="block text-2xs text-pve-text-muted mb-1">Evaluation Interval (seconds)</label>
          <input bind:value={editInterval} type="number" min="60" max="3600" class="w-full bg-gray-800 border border-pve-border text-xs text-white rounded px-2 py-1 focus:outline-none focus:ring-1 focus:ring-quantum-500" />
        </div>
        <div class="flex items-center gap-2">
          <input bind:checked={editEnabled} type="checkbox" id="drs-enabled" class="rounded bg-gray-800 border-pve-border text-quantum-500 focus:ring-quantum-500" />
          <label for="drs-enabled" class="text-xs text-white">Enable DRS</label>
        </div>
        <div class="flex items-end">
          <button
            class="w-full text-xs px-3 py-1.5 rounded bg-quantum-700 text-white hover:bg-quantum-600"
            on:click={saveConfig}
          >
            Save Configuration
          </button>
        </div>
      </div>
    </div>
  {/if}
</div>
