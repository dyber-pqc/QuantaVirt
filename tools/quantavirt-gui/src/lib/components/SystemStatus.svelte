<script lang="ts">
  export let systemInfo: any = null;
</script>

<div class="bg-gray-800 rounded-lg p-6">
  <h3 class="text-lg font-semibold text-white mb-4">System Status</h3>
  {#if systemInfo}
    <div class="space-y-2 text-sm">
      <p class="text-gray-400">Version: <span class="text-white">{systemInfo.version}</span></p>
      <p class="text-gray-400">Architecture: <span class="text-white">{systemInfo.arch}</span></p>
      <p class="text-gray-400">Total CPUs: <span class="text-white">{systemInfo.total_cpus}</span></p>
      <p class="text-gray-400">Total Memory: <span class="text-white">{systemInfo.total_memory} MB</span></p>
    </div>
  {:else}
    <p class="text-gray-400">Loading...</p>
  {/if}
</div>
