<script lang="ts">
  import { onMount } from 'svelte';
  import {
    listAlertRules, getFiringAlerts, createAlertRule, deleteAlertRule,
    queryMetrics, listHosts, getHostMetricsSummary
  } from '$lib/api/client';
  import type { AlertRule, AlertEvent, MetricSample, HostInfo } from '$lib/api/client';
  import { activeTab } from '$lib/stores/navigation';

  let rules: AlertRule[] = [];
  let firing: AlertEvent[] = [];
  let hosts: HostInfo[] = [];
  let metrics: MetricSample[] = [];
  let selectedHost = '';
  let selectedMetric = 'host.cpu.usage_pct';
  let selectedRange = '1h';
  let error = '';

  // New alert form
  let showNewAlert = false;
  let newAlertName = '';
  let newAlertMetric = 'host.cpu.usage_pct';
  let newAlertOp = '>';
  let newAlertThreshold = 90;
  let newAlertSeverity = 'warning';

  async function load() {
    try {
      [rules, firing, hosts] = await Promise.all([
        listAlertRules(),
        getFiringAlerts(),
        listHosts(),
      ]);
      if (hosts.length > 0 && !selectedHost) {
        selectedHost = hosts[0].id;
        await loadMetrics();
      }
      error = '';
    } catch (e: any) {
      error = e.message || 'Failed to load alerts data';
    }
  }

  async function loadMetrics() {
    if (!selectedHost) return;
    try {
      metrics = await queryMetrics(selectedHost, selectedMetric, selectedRange);
    } catch (e: any) {
      metrics = [];
    }
  }

  onMount(load);
  export function refresh() { load(); }

  async function handleCreateAlert() {
    try {
      await createAlertRule({
        name: newAlertName,
        metric_name: newAlertMetric,
        operator: newAlertOp,
        threshold: newAlertThreshold,
        severity: newAlertSeverity,
        enabled: true,
      });
      showNewAlert = false;
      newAlertName = '';
      await load();
    } catch (e: any) {
      error = e.message;
    }
  }

  async function handleDeleteRule(id: string) {
    try {
      await deleteAlertRule(id);
      await load();
    } catch (e: any) {
      error = e.message;
    }
  }

  function formatTime(ts: string): string {
    try {
      const d = new Date(ts);
      return d.toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
    } catch { return ts; }
  }

  function severityColor(sev: string): string {
    if (sev === 'critical') return 'bg-red-900 text-red-300';
    if (sev === 'warning') return 'bg-yellow-900 text-yellow-300';
    return 'bg-blue-900 text-blue-300';
  }

  $: tab = $activeTab;

  const metricOptions = [
    'host.cpu.usage_pct',
    'host.memory.usage_pct',
    'host.disk.read_mbps',
    'host.disk.write_mbps',
    'host.net.rx_mbps',
    'host.net.tx_mbps',
  ];

  const rangeOptions = [
    { value: '5m', label: '5 min' },
    { value: '15m', label: '15 min' },
    { value: '1h', label: '1 hour' },
    { value: '6h', label: '6 hours' },
    { value: '24h', label: '24 hours' },
    { value: '7d', label: '7 days' },
  ];

  const tabs = [
    { id: 'summary', label: 'Firing Alerts' },
    { id: 'rules', label: 'Alert Rules' },
    { id: 'metrics', label: 'Metrics' },
  ];
</script>

<!-- Tab bar -->
<div class="tab-bar flex-shrink-0">
  {#each tabs as t}
    <button class="tab-item" class:active={tab === t.id} on:click={() => activeTab.set(t.id)}>
      {t.label}
      {#if t.id === 'summary' && firing.length > 0}
        <span class="ml-1 px-1 py-0 bg-red-600 text-white rounded-full text-2xs">{firing.length}</span>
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
    <!-- Firing Alerts -->
    {#if firing.length > 0}
      <div class="bg-red-900/20 border border-red-800/50 rounded p-3 mb-4">
        <div class="flex items-center gap-2 mb-2">
          <span class="w-2 h-2 rounded-full bg-red-500 animate-pulse"></span>
          <span class="text-xs font-semibold text-red-300">{firing.length} Alert{firing.length !== 1 ? 's' : ''} Firing</span>
        </div>
      </div>
    {:else}
      <div class="bg-green-900/20 border border-green-800/50 rounded p-3 mb-4">
        <div class="flex items-center gap-2">
          <span class="w-2 h-2 rounded-full bg-green-500"></span>
          <span class="text-xs font-semibold text-green-300">All Clear</span>
          <span class="text-2xs text-pve-text-muted">No alerts currently firing</span>
        </div>
      </div>
    {/if}

    <div class="bg-pve-bg-card rounded border border-pve-border overflow-hidden">
      <table class="w-full">
        <thead>
          <tr class="text-left text-2xs text-pve-text-muted border-b border-pve-border bg-pve-bg-card">
            <th class="px-3 py-2 font-medium">State</th>
            <th class="px-3 py-2 font-medium">Rule</th>
            <th class="px-3 py-2 font-medium">Host</th>
            <th class="px-3 py-2 font-medium">Value</th>
            <th class="px-3 py-2 font-medium">Fired At</th>
          </tr>
        </thead>
        <tbody>
          {#each firing as alert}
            <tr class="border-b border-pve-border/50 hover:bg-pve-bg-card-hover text-xs">
              <td class="px-3 py-2">
                <span class="px-1.5 py-0.5 rounded text-2xs bg-red-900 text-red-300">{alert.state}</span>
              </td>
              <td class="px-3 py-2 text-white font-medium">{alert.rule_id}</td>
              <td class="px-3 py-2 text-pve-text-muted font-mono text-2xs">{alert.host_id || '-'}</td>
              <td class="px-3 py-2 text-pve-text-secondary">{alert.value !== null ? alert.value.toFixed(1) : '-'}</td>
              <td class="px-3 py-2 text-pve-text-muted text-2xs">{formatTime(alert.fired_at)}</td>
            </tr>
          {:else}
            <tr><td colspan="5" class="px-3 py-6 text-center text-pve-text-muted text-xs">No firing alerts</td></tr>
          {/each}
        </tbody>
      </table>
    </div>

  {:else if tab === 'rules'}
    <!-- Alert Rules -->
    <div class="flex items-center justify-between mb-3">
      <h3 class="text-xs font-semibold text-white">Alert Rules</h3>
      <button
        class="text-2xs px-3 py-1 rounded bg-quantum-700 text-white hover:bg-quantum-600"
        on:click={() => showNewAlert = !showNewAlert}
      >
        {showNewAlert ? 'Cancel' : '+ New Rule'}
      </button>
    </div>

    {#if showNewAlert}
      <div class="bg-pve-bg-card rounded p-4 border border-pve-border mb-4">
        <h4 class="text-xs font-semibold text-white mb-3">Create Alert Rule</h4>
        <div class="grid grid-cols-2 gap-3">
          <div>
            <label class="block text-2xs text-pve-text-muted mb-1">Name</label>
            <input bind:value={newAlertName} class="w-full bg-gray-800 border border-pve-border text-xs text-white rounded px-2 py-1 focus:outline-none focus:ring-1 focus:ring-quantum-500" placeholder="e.g. cpu_high" />
          </div>
          <div>
            <label class="block text-2xs text-pve-text-muted mb-1">Metric</label>
            <select bind:value={newAlertMetric} class="w-full bg-gray-800 border border-pve-border text-xs text-white rounded px-2 py-1 focus:outline-none focus:ring-1 focus:ring-quantum-500">
              {#each metricOptions as m}
                <option value={m}>{m}</option>
              {/each}
            </select>
          </div>
          <div>
            <label class="block text-2xs text-pve-text-muted mb-1">Operator</label>
            <select bind:value={newAlertOp} class="w-full bg-gray-800 border border-pve-border text-xs text-white rounded px-2 py-1 focus:outline-none focus:ring-1 focus:ring-quantum-500">
              <option value=">">{'>'} Greater than</option>
              <option value="<">{'<'} Less than</option>
              <option value=">=">{'≥'} Greater or equal</option>
              <option value="<=">{'≤'} Less or equal</option>
            </select>
          </div>
          <div>
            <label class="block text-2xs text-pve-text-muted mb-1">Threshold</label>
            <input bind:value={newAlertThreshold} type="number" class="w-full bg-gray-800 border border-pve-border text-xs text-white rounded px-2 py-1 focus:outline-none focus:ring-1 focus:ring-quantum-500" />
          </div>
          <div>
            <label class="block text-2xs text-pve-text-muted mb-1">Severity</label>
            <select bind:value={newAlertSeverity} class="w-full bg-gray-800 border border-pve-border text-xs text-white rounded px-2 py-1 focus:outline-none focus:ring-1 focus:ring-quantum-500">
              <option value="info">Info</option>
              <option value="warning">Warning</option>
              <option value="critical">Critical</option>
            </select>
          </div>
          <div class="flex items-end">
            <button
              class="w-full text-xs px-3 py-1 rounded bg-green-700 text-white hover:bg-green-600 disabled:opacity-50"
              disabled={!newAlertName}
              on:click={handleCreateAlert}
            >
              Create Rule
            </button>
          </div>
        </div>
      </div>
    {/if}

    <div class="bg-pve-bg-card rounded border border-pve-border overflow-hidden">
      <table class="w-full">
        <thead>
          <tr class="text-left text-2xs text-pve-text-muted border-b border-pve-border bg-pve-bg-card">
            <th class="px-3 py-2 font-medium">Name</th>
            <th class="px-3 py-2 font-medium">Metric</th>
            <th class="px-3 py-2 font-medium">Condition</th>
            <th class="px-3 py-2 font-medium">Severity</th>
            <th class="px-3 py-2 font-medium">Enabled</th>
            <th class="px-3 py-2 font-medium">Actions</th>
          </tr>
        </thead>
        <tbody>
          {#each rules as rule}
            <tr class="border-b border-pve-border/50 hover:bg-pve-bg-card-hover text-xs">
              <td class="px-3 py-2 text-white font-medium">{rule.name}</td>
              <td class="px-3 py-2 text-pve-text-muted font-mono text-2xs">{rule.metric_name}</td>
              <td class="px-3 py-2 text-pve-text-secondary">{rule.operator} {rule.threshold}</td>
              <td class="px-3 py-2">
                <span class="px-1.5 py-0.5 rounded text-2xs {severityColor(rule.severity)}">{rule.severity}</span>
              </td>
              <td class="px-3 py-2">
                <span class="text-2xs {rule.enabled ? 'text-green-400' : 'text-gray-500'}">{rule.enabled ? 'Yes' : 'No'}</span>
              </td>
              <td class="px-3 py-2">
                <button
                  class="text-2xs px-2 py-0.5 rounded bg-red-900/50 text-red-300 hover:bg-red-900"
                  on:click={() => handleDeleteRule(rule.id)}
                >
                  Delete
                </button>
              </td>
            </tr>
          {:else}
            <tr><td colspan="6" class="px-3 py-6 text-center text-pve-text-muted text-xs">No alert rules configured</td></tr>
          {/each}
        </tbody>
      </table>
    </div>

  {:else if tab === 'metrics'}
    <!-- Metrics Explorer -->
    <div class="bg-pve-bg-card rounded p-4 border border-pve-border mb-4">
      <h3 class="text-xs font-semibold text-white mb-3">Metrics Explorer</h3>
      <div class="flex gap-3 items-end">
        <div>
          <label class="block text-2xs text-pve-text-muted mb-1">Host</label>
          <select
            bind:value={selectedHost}
            on:change={loadMetrics}
            class="bg-gray-800 border border-pve-border text-xs text-white rounded px-2 py-1 focus:outline-none focus:ring-1 focus:ring-quantum-500"
          >
            {#each hosts as h}
              <option value={h.id}>{h.name}</option>
            {/each}
          </select>
        </div>
        <div>
          <label class="block text-2xs text-pve-text-muted mb-1">Metric</label>
          <select
            bind:value={selectedMetric}
            on:change={loadMetrics}
            class="bg-gray-800 border border-pve-border text-xs text-white rounded px-2 py-1 focus:outline-none focus:ring-1 focus:ring-quantum-500"
          >
            {#each metricOptions as m}
              <option value={m}>{m}</option>
            {/each}
          </select>
        </div>
        <div>
          <label class="block text-2xs text-pve-text-muted mb-1">Range</label>
          <select
            bind:value={selectedRange}
            on:change={loadMetrics}
            class="bg-gray-800 border border-pve-border text-xs text-white rounded px-2 py-1 focus:outline-none focus:ring-1 focus:ring-quantum-500"
          >
            {#each rangeOptions as r}
              <option value={r.value}>{r.label}</option>
            {/each}
          </select>
        </div>
        <button
          class="text-xs px-3 py-1 rounded bg-quantum-700 text-white hover:bg-quantum-600"
          on:click={loadMetrics}
        >
          Query
        </button>
      </div>
    </div>

    <!-- Metric Data -->
    {#if metrics.length > 0}
      <!-- Simple bar visualization -->
      <div class="bg-pve-bg-card rounded border border-pve-border p-4 mb-4">
        <div class="flex items-center justify-between mb-3">
          <h4 class="text-xs font-semibold text-white">{selectedMetric}</h4>
          <span class="text-2xs text-pve-text-muted">{metrics.length} samples</span>
        </div>
        <div class="h-32 flex items-end gap-px">
          {#each metrics.slice(-60) as sample}
            {@const maxVal = Math.max(...metrics.slice(-60).map(s => s.value), 1)}
            {@const pct = (sample.value / maxVal) * 100}
            <div
              class="flex-1 rounded-t {pct > 90 ? 'bg-red-500' : pct > 70 ? 'bg-yellow-500' : 'bg-quantum-500'}"
              style="height: {Math.max(pct, 2)}%"
              title="{sample.value.toFixed(1)} at {formatTime(sample.timestamp)}"
            ></div>
          {/each}
        </div>
        <div class="flex justify-between mt-1">
          <span class="text-2xs text-pve-text-muted">{metrics.length > 0 ? formatTime(metrics[0].timestamp) : ''}</span>
          <span class="text-2xs text-pve-text-muted">{metrics.length > 0 ? formatTime(metrics[metrics.length - 1].timestamp) : ''}</span>
        </div>
      </div>

      <!-- Raw data table -->
      <div class="bg-pve-bg-card rounded border border-pve-border overflow-hidden">
        <div class="px-3 py-2 border-b border-pve-border">
          <h4 class="text-xs font-semibold text-white">Raw Data</h4>
        </div>
        <div class="max-h-64 overflow-y-auto">
          <table class="w-full">
            <thead>
              <tr class="text-left text-2xs text-pve-text-muted border-b border-pve-border bg-pve-bg-card sticky top-0">
                <th class="px-3 py-2 font-medium">Time</th>
                <th class="px-3 py-2 font-medium">Host</th>
                <th class="px-3 py-2 font-medium">Metric</th>
                <th class="px-3 py-2 font-medium">Value</th>
              </tr>
            </thead>
            <tbody>
              {#each metrics as sample}
                <tr class="border-b border-pve-border/50 hover:bg-pve-bg-card-hover text-xs">
                  <td class="px-3 py-1.5 text-pve-text-muted text-2xs">{formatTime(sample.timestamp)}</td>
                  <td class="px-3 py-1.5 text-pve-text-muted font-mono text-2xs">{sample.host_id.slice(0, 8)}</td>
                  <td class="px-3 py-1.5 text-pve-text-secondary">{sample.metric_name}</td>
                  <td class="px-3 py-1.5 text-white">{sample.value.toFixed(2)}</td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      </div>
    {:else}
      <div class="bg-pve-bg-card rounded p-4 border border-pve-border text-center">
        <p class="text-pve-text-muted text-xs">No metric data available. Select a host and metric, then click Query.</p>
      </div>
    {/if}
  {/if}
</div>
