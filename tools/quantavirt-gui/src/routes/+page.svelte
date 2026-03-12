<script lang="ts">
  import { onMount } from 'svelte';
  import { getClusterStatus, getClusterHealth, getClusterEvents, getCryptoStatus } from '$lib/api/client';
  import type { ClusterStatus, ClusterHealth, EventInfo, CryptoSummary } from '$lib/api/client';
  import ResourceGauge from '$lib/components/ResourceGauge.svelte';
  import EventFeed from '$lib/components/EventFeed.svelte';
  import StatusBadge from '$lib/components/StatusBadge.svelte';

  let status: ClusterStatus | null = null;
  let health: ClusterHealth | null = null;
  let events: EventInfo[] = [];
  let crypto: CryptoSummary | null = null;
  let error = '';

  onMount(async () => {
    try {
      [status, health, events, crypto] = await Promise.all([
        getClusterStatus(),
        getClusterHealth(),
        getClusterEvents(20),
        getCryptoStatus(),
      ]);
    } catch (e: any) {
      error = e.message || 'Failed to connect to QuantaCenter';
    }
  });
</script>

<div class="space-y-6">
  <div class="flex items-center justify-between">
    <h1 class="text-2xl font-bold text-white">Dashboard</h1>
    {#if health}
      <StatusBadge state={health.status} />
    {/if}
  </div>

  {#if error}
    <div class="bg-red-900/50 border border-red-700 rounded-lg p-4">
      <p class="text-red-300 text-sm">{error}</p>
      <p class="text-red-400 text-xs mt-1">Ensure QuantaCenter is running on localhost:8443</p>
    </div>
  {:else if !status}
    <div class="text-gray-400">Loading cluster data...</div>
  {:else}
    <!-- Summary cards -->
    <div class="grid grid-cols-2 md:grid-cols-4 gap-4">
      <div class="bg-gray-800 rounded-lg p-4">
        <div class="text-2xl font-bold text-white">{status.hosts_online}</div>
        <div class="text-xs text-gray-400">Hosts Online</div>
      </div>
      <div class="bg-gray-800 rounded-lg p-4">
        <div class="text-2xl font-bold text-white">{status.vms_running}</div>
        <div class="text-xs text-gray-400">VMs Running</div>
      </div>
      <div class="bg-gray-800 rounded-lg p-4">
        <div class="text-2xl font-bold text-white">{status.vms_total}</div>
        <div class="text-xs text-gray-400">Total VMs</div>
      </div>
      <div class="bg-gray-800 rounded-lg p-4">
        <div class="flex items-center gap-2">
          <div class="w-2 h-2 rounded-full {status.pqc_tls ? 'bg-green-400' : 'bg-red-400'}"></div>
          <span class="text-sm text-white">{status.pqc_tls ? 'PQC-TLS' : 'No PQC'}</span>
        </div>
        <div class="text-xs text-gray-400 mt-1">{crypto?.key_exchange || 'N/A'}</div>
      </div>
    </div>

    <!-- Resource gauges -->
    <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
      <ResourceGauge label="vCPUs" used={status.vcpus_used} total={status.vcpus_total} />
      <ResourceGauge label="Memory" used={status.memory_used_mb} total={status.memory_total_mb} unit=" MB" />
    </div>

    <!-- Events + PQC -->
    <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
      <EventFeed {events} />

      <div class="bg-gray-800 rounded-lg p-4">
        <h3 class="text-sm font-semibold text-white mb-3">PQC Crypto Status</h3>
        {#if crypto}
          <div class="space-y-2 text-sm">
            <div class="flex justify-between">
              <span class="text-gray-400">TLS</span>
              <span class="{crypto.pqc_tls_enabled ? 'text-green-400' : 'text-red-400'}">
                {crypto.pqc_tls_enabled ? 'Enabled' : 'Disabled'}
              </span>
            </div>
            <div class="flex justify-between">
              <span class="text-gray-400">Key Exchange</span>
              <span class="text-white">{crypto.key_exchange}</span>
            </div>
            <div class="flex justify-between">
              <span class="text-gray-400">PQC-Capable Hosts</span>
              <span class="text-white">{crypto.hosts_pqc_capable} / {crypto.hosts_total}</span>
            </div>
          </div>
        {/if}
      </div>
    </div>
  {/if}
</div>
