<script lang="ts">
  import { onMount } from 'svelte';
  import { getNetworkSummary } from '$lib/api/client';
  import type { NetworkSummary } from '$lib/api/client';
  import { Network } from 'lucide-svelte';

  let summary: NetworkSummary | null = null;
  let error = '';

  onMount(async () => {
    try {
      summary = await getNetworkSummary();
    } catch (e: any) {
      error = e.message;
    }
  });
</script>

<div class="space-y-6">
  <h1 class="text-2xl font-bold text-white">Network</h1>

  {#if error}
    <div class="bg-red-900/50 border border-red-700 rounded-lg p-3 text-red-300 text-sm">{error}</div>
  {:else if summary}
    <div class="bg-gray-800 rounded-lg p-6">
      <div class="flex items-center gap-3 mb-4">
        <Network size={24} class="text-quantum-500" />
        <h3 class="text-lg font-semibold text-white">Network Overview</h3>
      </div>
      <div class="grid grid-cols-2 gap-4">
        <div class="bg-gray-700/50 rounded-lg p-4">
          <div class="text-2xl font-bold text-white">{summary.hosts_with_networking}</div>
          <div class="text-xs text-gray-400">Hosts with Networking</div>
        </div>
        <div class="bg-gray-700/50 rounded-lg p-4">
          <p class="text-sm text-gray-400">{summary.message}</p>
        </div>
      </div>
    </div>
  {:else}
    <div class="text-gray-400">Loading...</div>
  {/if}
</div>
