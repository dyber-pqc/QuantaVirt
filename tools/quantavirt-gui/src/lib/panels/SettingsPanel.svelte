<script lang="ts">
  import { getBaseUrl, setBaseUrl } from '$lib/api/client';

  let url = getBaseUrl();
  let saved = false;

  function handleSave() {
    setBaseUrl(url);
    saved = true;
    setTimeout(() => (saved = false), 2000);
  }
</script>

<div class="tab-bar flex-shrink-0">
  <button class="tab-item active">Settings</button>
</div>

<div class="flex-1 overflow-y-auto p-4">
  <div class="bg-pve-bg-card rounded border border-pve-border p-4 mb-3">
    <h3 class="text-xs font-semibold text-white mb-3">QuantaCenter Connection</h3>
    <div class="max-w-md space-y-2">
      <div>
        <label class="block text-2xs text-pve-text-muted mb-0.5">Server URL</label>
        <input
          bind:value={url}
          class="bg-gray-800 border border-pve-border text-pve-text-primary rounded px-2 py-1.5 text-xs w-full focus:outline-none focus:ring-1 focus:ring-quantum-500"
        />
        <p class="text-2xs text-pve-text-muted mt-1">Changing the address logs you out.</p>
      </div>
      <div class="flex items-center gap-2">
        <button class="pve-btn bg-quantum-600 hover:bg-quantum-500 text-white" on:click={handleSave}>
          Save
        </button>
        {#if saved}
          <span class="text-green-400 text-2xs">Saved</span>
        {/if}
      </div>
    </div>
  </div>

  <div class="bg-pve-bg-card rounded border border-pve-border p-4">
    <h3 class="text-xs font-semibold text-white mb-2">About</h3>
    <div class="space-y-1 text-2xs text-pve-text-muted">
      <p>QuantaVirt Management UI v0.3.0</p>
      <p>Copyright (c) 2024 Dyber, Inc.</p>
      <p>License: Apache-2.0 OR GPL-2.0</p>
      <p class="mt-2 pt-2 border-t border-pve-border">
        Powered by QUAC100 PQC Accelerator with ML-KEM-768, ML-DSA-65, and QRNG hardware.
        All management plane communications protected by PQC-TLS 1.3.
      </p>
    </div>
  </div>
</div>
