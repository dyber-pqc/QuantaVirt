<script lang="ts">
  import { onMount, onDestroy } from 'svelte';
  import { getClusterStatus, getClusterHealth, getClusterEvents, getCryptoStatus, listHosts, getBaseUrl } from '$lib/api/client';
  import type { ClusterStatus, ClusterHealth, EventInfo, CryptoSummary, HostInfo } from '$lib/api/client';
  import { activeTab } from '$lib/stores/navigation';

  let status: ClusterStatus | null = null;
  let health: ClusterHealth | null = null;
  let events: EventInfo[] = [];
  let crypto: CryptoSummary | null = null;
  let hosts: HostInfo[] = [];
  let error = '';
  let refreshTimer: ReturnType<typeof setInterval> | null = null;

  async function load() {
    try {
      [status, health, events, crypto, hosts] = await Promise.all([
        getClusterStatus(),
        getClusterHealth(),
        getClusterEvents(50),
        getCryptoStatus(),
        listHosts(),
      ]);
      error = '';
    } catch (e: any) {
      error = e.message || 'Failed to connect to QuantaCenter';
    }
  }

  onMount(() => {
    load();
    // Auto-refresh every 10 seconds
    refreshTimer = setInterval(load, 10000);
  });

  onDestroy(() => {
    if (refreshTimer) {
      clearInterval(refreshTimer);
      refreshTimer = null;
    }
  });

  export function refresh() { load(); }

  $: cpuPct = status && status.vcpus_total > 0 ? Math.round((status.vcpus_used / status.vcpus_total) * 100) : 0;
  $: memPct = status && status.memory_total_mb > 0 ? Math.round((status.memory_used_mb / status.memory_total_mb) * 100) : 0;

  // Derive host counts from loaded hosts array (health endpoint doesn't provide these)
  $: hostsOnline = hosts.filter(h => h.state === 'online').length;
  $: hostsOffline = hosts.filter(h => h.state === 'offline').length;
  $: hostsMaintenance = hosts.filter(h => h.state === 'maintenance').length;

  function barColor(pct: number): string {
    if (pct > 90) return 'red';
    if (pct > 70) return 'yellow';
    return 'green';
  }

  function formatTime(ts: string): string {
    try {
      const d = new Date(ts);
      return d.toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
    } catch {
      return ts;
    }
  }

  $: tab = $activeTab;

  const tabs = [
    { id: 'summary', label: 'Summary' },
    { id: 'hosts', label: 'Hosts' },
    { id: 'events', label: 'Events' },
    { id: 'security', label: 'PQC Security' },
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
      <p class="text-red-400 text-2xs mt-1">Ensure QuantaCenter is running{getBaseUrl() ? ` at ${getBaseUrl()}` : ''}</p>
    </div>
  {/if}

  {#if tab === 'summary'}
    {#if status}
      <!-- Cluster Resource Summary -->
      <div class="grid grid-cols-2 lg:grid-cols-4 gap-3 mb-4">
        <div class="bg-pve-bg-card rounded p-3 border border-pve-border">
          <div class="text-2xs text-pve-text-muted uppercase tracking-wide mb-1">Nodes</div>
          <div class="text-lg font-bold text-white">{status.hosts_online}<span class="text-xs text-pve-text-muted font-normal"> / {hosts.length}</span></div>
          <div class="text-2xs text-pve-text-muted">online</div>
        </div>
        <div class="bg-pve-bg-card rounded p-3 border border-pve-border">
          <div class="text-2xs text-pve-text-muted uppercase tracking-wide mb-1">VMs</div>
          <div class="text-lg font-bold text-white">{status.vms_running}<span class="text-xs text-pve-text-muted font-normal"> / {status.vms_total}</span></div>
          <div class="text-2xs text-pve-text-muted">running</div>
        </div>
        <div class="bg-pve-bg-card rounded p-3 border border-pve-border">
          <div class="text-2xs text-pve-text-muted uppercase tracking-wide mb-1">CPU Usage</div>
          <div class="text-lg font-bold text-white">{cpuPct}%</div>
          <div class="resource-bar mt-1">
            <div class="resource-bar-fill {barColor(cpuPct)}" style="width: {cpuPct}%"></div>
          </div>
          <div class="text-2xs text-pve-text-muted mt-1">{status.vcpus_used} / {status.vcpus_total} vCPUs</div>
        </div>
        <div class="bg-pve-bg-card rounded p-3 border border-pve-border">
          <div class="text-2xs text-pve-text-muted uppercase tracking-wide mb-1">Memory</div>
          <div class="text-lg font-bold text-white">{memPct}%</div>
          <div class="resource-bar mt-1">
            <div class="resource-bar-fill {barColor(memPct)}" style="width: {memPct}%"></div>
          </div>
          <div class="text-2xs text-pve-text-muted mt-1">{status.memory_used_mb} / {status.memory_total_mb} MB</div>
        </div>
      </div>

      <!-- PQC Status Banner -->
      <div class="bg-pve-bg-card rounded p-3 border border-pve-border mb-4">
        <div class="flex items-center justify-between">
          <div class="flex items-center gap-2">
            <span class="status-dot {status.pqc_tls ? 'running' : 'offline'}"></span>
            <span class="text-xs text-white font-medium">Post-Quantum Cryptography</span>
          </div>
          <div class="flex items-center gap-4 text-2xs">
            <span class="text-pve-text-muted">TLS: <span class="{status.pqc_tls ? 'text-green-400' : 'text-red-400'}">{status.pqc_tls ? 'ML-KEM-768' : 'Disabled'}</span></span>
            {#if crypto}
              <span class="text-pve-text-muted">Key Exchange: <span class="text-white">{crypto.key_exchange}</span></span>
              <span class="text-pve-text-muted">PQC Hosts: <span class="text-white">{crypto.hosts_pqc_capable}/{crypto.hosts_total}</span></span>
            {/if}
          </div>
        </div>
      </div>

      <!-- Cluster Health -->
      {#if health}
        <div class="bg-pve-bg-card rounded p-3 border border-pve-border mb-4">
          <h3 class="text-xs font-semibold text-white mb-2">Cluster Health</h3>
          <div class="grid grid-cols-4 gap-3">
            <div class="text-center">
              <div class="text-sm font-bold text-green-400">{hostsOnline}</div>
              <div class="text-2xs text-pve-text-muted">Online</div>
            </div>
            <div class="text-center">
              <div class="text-sm font-bold text-red-400">{hostsOffline}</div>
              <div class="text-2xs text-pve-text-muted">Offline</div>
            </div>
            <div class="text-center">
              <div class="text-sm font-bold text-yellow-400">{hostsMaintenance}</div>
              <div class="text-2xs text-pve-text-muted">Maintenance</div>
            </div>
            <div class="text-center">
              <div class="text-sm font-bold {health.status === 'healthy' ? 'text-green-400' : 'text-yellow-400'}">{health.status}</div>
              <div class="text-2xs text-pve-text-muted">Status</div>
            </div>
          </div>
        </div>
      {/if}

      <!-- Recent Events (compact) -->
      {#if events.length > 0}
        <div class="bg-pve-bg-card rounded border border-pve-border">
          <div class="px-3 py-2 border-b border-pve-border">
            <h3 class="text-xs font-semibold text-white">Recent Events</h3>
          </div>
          <div class="max-h-48 overflow-y-auto">
            {#each events.slice(0, 15) as ev}
              <div class="px-3 py-1.5 border-b border-pve-border/50 flex items-center gap-2 text-2xs hover:bg-pve-bg-card-hover">
                <span class="text-pve-text-muted whitespace-nowrap w-28 flex-shrink-0">{formatTime(ev.timestamp)}</span>
                <span class="text-pve-text-secondary">{ev.entity_type}</span>
                <span class="text-quantum-400">{ev.action}</span>
                {#if ev.details}
                  <span class="text-pve-text-muted truncate">{ev.details}</span>
                {/if}
              </div>
            {/each}
          </div>
        </div>
      {/if}
    {:else if !error}
      <div class="text-pve-text-muted text-xs">Loading cluster data...</div>
    {/if}

  {:else if tab === 'hosts'}
    <!-- Hosts table -->
    <div class="bg-pve-bg-card rounded border border-pve-border overflow-hidden">
      <table class="w-full">
        <thead>
          <tr class="text-left text-2xs text-pve-text-muted border-b border-pve-border bg-pve-bg-card">
            <th class="px-3 py-2 font-medium">Status</th>
            <th class="px-3 py-2 font-medium">Name</th>
            <th class="px-3 py-2 font-medium">Address</th>
            <th class="px-3 py-2 font-medium">CPU</th>
            <th class="px-3 py-2 font-medium">Memory</th>
            <th class="px-3 py-2 font-medium">PQC</th>
            <th class="px-3 py-2 font-medium">Version</th>
          </tr>
        </thead>
        <tbody>
          {#each hosts as host}
            <tr class="border-b border-pve-border/50 hover:bg-pve-bg-card-hover text-xs cursor-pointer"
              on:click={() => { import('$lib/stores/navigation').then(m => m.selectNode('node', host.id, host.name)); }}
            >
              <td class="px-3 py-2"><span class="status-dot {host.state === 'online' ? 'online' : host.state === 'maintenance' ? 'maintenance' : 'offline'}"></span></td>
              <td class="px-3 py-2 text-white font-medium">{host.name}</td>
              <td class="px-3 py-2 text-pve-text-muted font-mono text-2xs">{host.address}</td>
              <td class="px-3 py-2 text-pve-text-secondary">{host.vcpus_used}/{host.vcpus_total}</td>
              <td class="px-3 py-2 text-pve-text-secondary">{host.memory_used}/{host.memory_mb} MB</td>
              <td class="px-3 py-2">
                <span class="text-2xs {host.pqc_capable ? 'text-green-400' : 'text-pve-text-muted'}">{host.pqc_capable ? 'Yes' : 'No'}</span>
              </td>
              <td class="px-3 py-2 text-pve-text-muted text-2xs">{host.version || '-'}</td>
            </tr>
          {:else}
            <tr><td colspan="7" class="px-3 py-6 text-center text-pve-text-muted text-xs">No hosts registered</td></tr>
          {/each}
        </tbody>
      </table>
    </div>

  {:else if tab === 'events'}
    <!-- Full events log -->
    <div class="bg-pve-bg-card rounded border border-pve-border overflow-hidden">
      <table class="w-full">
        <thead>
          <tr class="text-left text-2xs text-pve-text-muted border-b border-pve-border bg-pve-bg-card">
            <th class="px-3 py-2 font-medium">Time</th>
            <th class="px-3 py-2 font-medium">Type</th>
            <th class="px-3 py-2 font-medium">Action</th>
            <th class="px-3 py-2 font-medium">Entity</th>
            <th class="px-3 py-2 font-medium">Details</th>
          </tr>
        </thead>
        <tbody>
          {#each events as ev}
            <tr class="border-b border-pve-border/50 hover:bg-pve-bg-card-hover text-xs">
              <td class="px-3 py-2 text-pve-text-muted whitespace-nowrap text-2xs">{formatTime(ev.timestamp)}</td>
              <td class="px-3 py-2 text-pve-text-secondary">{ev.entity_type}</td>
              <td class="px-3 py-2 text-quantum-400">{ev.action}</td>
              <td class="px-3 py-2 text-pve-text-muted font-mono text-2xs">{ev.entity_id.slice(0, 8)}</td>
              <td class="px-3 py-2 text-pve-text-muted truncate max-w-xs">{ev.details || '-'}</td>
            </tr>
          {:else}
            <tr><td colspan="5" class="px-3 py-6 text-center text-pve-text-muted text-xs">No events</td></tr>
          {/each}
        </tbody>
      </table>
    </div>

  {:else if tab === 'security'}
    <!-- PQC Security details -->
    {#if crypto}
      <div class="grid grid-cols-1 md:grid-cols-2 gap-3">
        <div class="bg-pve-bg-card rounded p-4 border border-pve-border">
          <h3 class="text-xs font-semibold text-white mb-3">PQC-TLS Status</h3>
          <div class="space-y-2">
            <div class="flex justify-between text-xs">
              <span class="text-pve-text-muted">TLS 1.3</span>
              <span class="{crypto.pqc_tls_enabled ? 'text-green-400' : 'text-red-400'}">
                {crypto.pqc_tls_enabled ? 'Enabled' : 'Disabled'}
              </span>
            </div>
            <div class="flex justify-between text-xs">
              <span class="text-pve-text-muted">Key Exchange</span>
              <span class="text-white font-mono text-2xs">{crypto.key_exchange}</span>
            </div>
            <div class="flex justify-between text-xs">
              <span class="text-pve-text-muted">PQC-Capable Hosts</span>
              <span class="text-white">{crypto.hosts_pqc_capable} / {crypto.hosts_total}</span>
            </div>
          </div>
        </div>

        <div class="bg-pve-bg-card rounded p-4 border border-pve-border">
          <h3 class="text-xs font-semibold text-white mb-3">Algorithms</h3>
          <div class="space-y-2">
            <div class="flex items-center gap-2">
              <span class="px-1.5 py-0.5 bg-quantum-900 text-quantum-300 rounded text-2xs font-mono">ML-KEM-768</span>
              <span class="text-pve-text-muted text-2xs">Key Encapsulation</span>
            </div>
            <div class="flex items-center gap-2">
              <span class="px-1.5 py-0.5 bg-quantum-900 text-quantum-300 rounded text-2xs font-mono">ML-DSA-65</span>
              <span class="text-pve-text-muted text-2xs">Digital Signatures</span>
            </div>
            <div class="flex items-center gap-2">
              <span class="px-1.5 py-0.5 bg-quantum-900 text-quantum-300 rounded text-2xs font-mono">X25519MLKEM768</span>
              <span class="text-pve-text-muted text-2xs">Hybrid TLS Key Exchange</span>
            </div>
          </div>
        </div>

        <div class="bg-pve-bg-card rounded p-4 border border-pve-border md:col-span-2">
          <h3 class="text-xs font-semibold text-white mb-2">QUAC100 PQC Accelerator</h3>
          <p class="text-pve-text-muted text-2xs leading-relaxed">
            QuantaVirt uses the QUAC100 PCIe hardware accelerator for ML-KEM, ML-DSA, and QRNG operations.
            PQC-TLS 1.3 with ML-KEM-768 hybrid key exchange protects all management plane communication
            between QuantaCenter, host agents, and the management GUI.
          </p>
        </div>
      </div>
    {:else}
      <div class="text-pve-text-muted text-xs">Loading security info...</div>
    {/if}
  {/if}
</div>
