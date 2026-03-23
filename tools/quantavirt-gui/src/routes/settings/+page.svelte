<script lang="ts">
  import { getBaseUrl, setBaseUrl } from '$lib/api/client';
  import { auth, isAuthenticated, logout } from '$lib/stores/auth';

  let url = getBaseUrl();
  let saved = false;

  function handleSave() {
    setBaseUrl(url);
    saved = true;
    setTimeout(() => (saved = false), 2000);
  }

  function handleLogout() {
    logout();
  }

  $: currentAuth = $auth;
  $: authenticated = $isAuthenticated;
</script>

<div class="space-y-6">
  <h1 class="text-2xl font-bold text-white">Settings</h1>

  <div class="bg-gray-800 rounded-lg p-6 space-y-4">
    <h3 class="text-lg font-semibold text-white">QuantaCenter Connection</h3>
    <div class="max-w-md space-y-3">
      <div>
        <label class="block text-sm text-gray-400 mb-1">Server URL</label>
        <input bind:value={url} placeholder="http://localhost:8443 (empty = use Vite proxy)" class="w-full bg-gray-700 text-white rounded px-3 py-2 text-sm" />
        <p class="text-xs text-gray-500 mt-1">Leave empty in dev mode to use the Vite proxy. Set to http://localhost:8443 in production.</p>
      </div>
      <button on:click={handleSave} class="px-4 py-2 bg-quantum-600 hover:bg-quantum-500 text-white rounded text-sm">
        Save
      </button>
      {#if saved}
        <span class="text-green-400 text-sm ml-2">Saved</span>
      {/if}
    </div>
  </div>

  <div class="bg-gray-800 rounded-lg p-6 space-y-4">
    <h3 class="text-lg font-semibold text-white">Authentication</h3>
    {#if authenticated}
      <div class="space-y-2 text-sm">
        <div class="flex items-center gap-2">
          <span class="text-gray-400">Logged in as:</span>
          <span class="text-white font-medium">{currentAuth.username || 'Unknown'}</span>
          <span class="px-1.5 py-0.5 bg-quantum-900 text-quantum-300 rounded text-xs">{currentAuth.role || 'user'}</span>
        </div>
        {#if currentAuth.expiresAt}
          <div class="text-xs text-gray-500">
            Token expires: {new Date(currentAuth.expiresAt * 1000).toLocaleString()}
          </div>
        {/if}
        <button on:click={handleLogout} class="px-4 py-2 bg-red-700 hover:bg-red-600 text-white rounded text-sm">
          Logout
        </button>
      </div>
    {:else}
      <p class="text-gray-400 text-sm">Not authenticated. You will be redirected to the login page.</p>
    {/if}
  </div>

  <div class="bg-gray-800 rounded-lg p-6">
    <h3 class="text-lg font-semibold text-white mb-2">About</h3>
    <div class="space-y-1 text-sm text-gray-400">
      <p>QuantaVirt Management UI v0.3.0</p>
      <p>Copyright (c) 2024 Dyber, Inc.</p>
      <p>License: Apache-2.0 OR GPL-2.0</p>
    </div>
  </div>
</div>
