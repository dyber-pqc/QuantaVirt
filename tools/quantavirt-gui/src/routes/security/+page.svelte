<script lang="ts">
  import { onMount } from 'svelte';
  import { getCryptoStatus } from '$lib/api/client';
  import type { CryptoSummary } from '$lib/api/client';
  import { Shield } from 'lucide-svelte';

  let crypto: CryptoSummary | null = null;
  let error = '';

  onMount(async () => {
    try {
      crypto = await getCryptoStatus();
    } catch (e: any) {
      error = e.message;
    }
  });
</script>

<div class="space-y-6">
  <h1 class="text-2xl font-bold text-white">Security</h1>

  {#if error}
    <div class="bg-red-900/50 border border-red-700 rounded-lg p-3 text-red-300 text-sm">{error}</div>
  {:else if crypto}
    <div class="grid grid-cols-1 md:grid-cols-2 gap-6">
      <div class="bg-gray-800 rounded-lg p-6">
        <div class="flex items-center gap-3 mb-4">
          <Shield size={24} class="text-quantum-500" />
          <h3 class="text-lg font-semibold text-white">PQC-TLS Status</h3>
        </div>
        <div class="space-y-3">
          <div class="flex justify-between">
            <span class="text-gray-400">TLS 1.3</span>
            <span class="{crypto.pqc_tls_enabled ? 'text-green-400' : 'text-red-400'}">
              {crypto.pqc_tls_enabled ? 'Enabled' : 'Disabled'}
            </span>
          </div>
          <div class="flex justify-between">
            <span class="text-gray-400">Key Exchange</span>
            <span class="text-white font-mono text-sm">{crypto.key_exchange}</span>
          </div>
          <div class="flex justify-between">
            <span class="text-gray-400">PQC Hosts</span>
            <span class="text-white">{crypto.hosts_pqc_capable} / {crypto.hosts_total}</span>
          </div>
        </div>
      </div>

      <div class="bg-gray-800 rounded-lg p-6">
        <h3 class="text-lg font-semibold text-white mb-4">Supported Algorithms</h3>
        <div class="space-y-2">
          <div class="flex items-center gap-2">
            <span class="px-2 py-1 bg-quantum-900 text-quantum-300 rounded text-xs">ML-KEM-768</span>
            <span class="text-gray-400 text-sm">Key Encapsulation</span>
          </div>
          <div class="flex items-center gap-2">
            <span class="px-2 py-1 bg-quantum-900 text-quantum-300 rounded text-xs">ML-DSA-65</span>
            <span class="text-gray-400 text-sm">Digital Signatures</span>
          </div>
          <div class="flex items-center gap-2">
            <span class="px-2 py-1 bg-quantum-900 text-quantum-300 rounded text-xs">X25519MLKEM768</span>
            <span class="text-gray-400 text-sm">Hybrid Key Exchange</span>
          </div>
        </div>
      </div>
    </div>

    <div class="bg-gray-800 rounded-lg p-6">
      <h3 class="text-lg font-semibold text-white mb-4">QUAC100 PQC Accelerator</h3>
      <p class="text-gray-400 text-sm">
        QuantaVirt uses the QUAC100 PCIe hardware accelerator for ML-KEM, ML-DSA, and QRNG operations.
        PQC-TLS 1.3 with ML-KEM-768 hybrid key exchange protects all management plane communication.
      </p>
    </div>
  {:else}
    <div class="text-gray-400">Loading...</div>
  {/if}
</div>
