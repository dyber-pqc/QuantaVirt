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

<div class="space-y-6">
  <h1 class="text-2xl font-bold text-white">Settings</h1>

  <div class="bg-gray-800 rounded-lg p-6 space-y-4">
    <h3 class="text-lg font-semibold text-white">QuantaCenter Connection</h3>
    <div class="max-w-md space-y-3">
      <div>
        <label class="block text-sm text-gray-400 mb-1">Server URL</label>
        <input bind:value={url} class="w-full bg-gray-700 text-white rounded px-3 py-2 text-sm" />
      </div>
      <button on:click={handleSave} class="px-4 py-2 bg-quantum-600 hover:bg-quantum-500 text-white rounded text-sm">
        Save
      </button>
      {#if saved}
        <span class="text-green-400 text-sm ml-2">Saved</span>
      {/if}
    </div>
  </div>

  <div class="bg-gray-800 rounded-lg p-6">
    <h3 class="text-lg font-semibold text-white mb-2">About</h3>
    <div class="space-y-1 text-sm text-gray-400">
      <p>QuantaVirt Management UI v0.2.0</p>
      <p>Copyright (c) 2024 Dyber, Inc.</p>
      <p>License: Apache-2.0 OR GPL-2.0</p>
    </div>
  </div>
</div>
