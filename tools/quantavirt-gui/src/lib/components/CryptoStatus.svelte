<script lang="ts">
  import { Shield } from 'lucide-svelte';
  export let cryptoStatus: any = null;
</script>

<div class="bg-gray-800 rounded-lg p-6 col-span-2">
  <h3 class="text-lg font-semibold text-white mb-4 flex items-center gap-2">
    <Shield size={20} class="text-quantum-500" />
    PQC Status
  </h3>
  {#if cryptoStatus}
    <div class="grid grid-cols-2 gap-4 text-sm">
      <div>
        <p class="text-gray-400">QUAC100: 
          <span class="{cryptoStatus.quac100_present ? 'text-green-400' : 'text-red-400'}">
            {cryptoStatus.quac100_present ? 'Present' : 'Not Found'}
          </span>
        </p>
        <p class="text-gray-400">Status: <span class="text-white">{cryptoStatus.quac100_status}</span></p>
      </div>
      <div>
        <p class="text-gray-400 mb-1">Algorithms:</p>
        <div class="flex flex-wrap gap-1">
          {#each cryptoStatus.algorithms as algo}
            <span class="px-2 py-0.5 bg-quantum-900 text-quantum-300 rounded text-xs">{algo}</span>
          {/each}
        </div>
      </div>
    </div>
  {:else}
    <p class="text-gray-400">Loading...</p>
  {/if}
</div>
