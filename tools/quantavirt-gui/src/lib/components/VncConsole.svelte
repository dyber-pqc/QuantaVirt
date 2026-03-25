<!--
  QuantaVirt GUI — VNC Console Component
  File: tools/quantavirt-gui/src/lib/components/VncConsole.svelte
  Copyright (c) 2024 Dyber, Inc.
  SPDX-License-Identifier: Apache-2.0 OR GPL-2.0

  Displays VNC connection details for a running VM and provides a button
  to open a noVNC session via the QuantaCenter WebSocket proxy.
-->

<script lang="ts">
  import { onMount } from 'svelte';
  import { getVmConsoleInfo } from '$lib/api/client';
  import type { VmConsoleInfo } from '$lib/api/client';

  export let vmId: string;
  export let vmName: string = '';

  let info: VmConsoleInfo | null = null;
  let loading = true;
  let error = '';

  onMount(async () => {
    await fetchConsoleInfo();
  });

  async function fetchConsoleInfo() {
    loading = true;
    error = '';
    try {
      info = await getVmConsoleInfo(vmId);
    } catch (e: any) {
      error = e.message || 'Failed to get console info';
    } finally {
      loading = false;
    }
  }

  function openNoVncWindow() {
    if (!info) return;
    // Construct a noVNC URL pointing to the QuantaCenter WebSocket proxy.
    // noVNC expects: vnc.html?host=HOST&port=PORT&path=PATH
    const loc = window.location;
    const wsPath = `api/v1/vms/${vmId}/console`;
    const token = typeof localStorage !== 'undefined'
      ? localStorage.getItem('quantavirt_token') || ''
      : '';
    // If noVNC is deployed at /novnc/, use that; otherwise open VNC details.
    const noVncUrl = `/novnc/vnc.html?autoconnect=true&resize=scale&path=${encodeURIComponent(wsPath + (token ? '?token=' + token : ''))}`;
    window.open(noVncUrl, `vnc-${vmId}`, 'width=1280,height=800,menubar=no,toolbar=no');
  }

  function copyToClipboard(text: string) {
    navigator.clipboard.writeText(text).catch(() => {});
  }

  export let onClose: (() => void) | undefined = undefined;
</script>

<!-- svelte-ignore a11y-click-events-have-key-events a11y-no-noninteractive-element-interactions -->
<div class="fixed inset-0 bg-black/60 flex items-center justify-center z-50" on:click|self={() => onClose?.()} role="dialog" aria-modal="true" aria-label="VNC Console">
  <div class="bg-gray-800 rounded-lg p-6 w-full max-w-lg shadow-xl border border-gray-700">
    <div class="flex items-center justify-between mb-4">
      <h3 class="text-lg text-white font-semibold">
        VNC Console: {vmName || vmId}
      </h3>
      {#if onClose}
        <button on:click={onClose} class="text-gray-400 hover:text-white text-xl leading-none">&times;</button>
      {/if}
    </div>

    {#if loading}
      <div class="flex items-center justify-center py-8">
        <div class="text-gray-400 text-sm">Querying console info...</div>
      </div>
    {:else if error}
      <div class="bg-red-900/50 border border-red-700 rounded-lg p-3 text-red-300 text-sm mb-4">
        {error}
      </div>
      <button on:click={fetchConsoleInfo} class="px-4 py-2 bg-gray-700 hover:bg-gray-600 text-white rounded text-sm transition-colors">
        Retry
      </button>
    {:else if info}
      <div class="space-y-4">
        <!-- PQC-Secured VNC Connection (QuantaVNC) -->
        <div class="bg-gray-900 rounded-lg p-4">
          <div class="text-xs text-gray-500 uppercase tracking-wider mb-2">
            <span class="text-green-400">&#x1f512;</span> PQC-Secured VNC (QuantaVNC)
          </div>
          <div class="flex items-center gap-2">
            <code class="text-green-400 text-sm font-mono flex-1">{info.host}:{info.vnc_port}</code>
            <button
              on:click={() => copyToClipboard(`${info?.host}:${info?.vnc_port}`)}
              class="text-xs px-2 py-1 rounded bg-gray-700 hover:bg-gray-600 text-gray-300 transition-colors"
              title="Copy to clipboard"
            >
              Copy
            </button>
          </div>
          <p class="text-xs text-gray-500 mt-2">
            Connect with <a href="https://github.com/dyber-pqc/QuantaVNC/releases" target="_blank" rel="noopener noreferrer" class="text-quantum-400 hover:text-quantum-300 underline">QuantaVNC</a>
            for ML-KEM-768 encrypted sessions. Also compatible with TigerVNC and RealVNC (without PQC).
          </p>
          <div class="mt-2 flex items-center gap-1">
            <span class="inline-block w-2 h-2 rounded-full bg-green-500"></span>
            <span class="text-xs text-green-400">ML-KEM-768 + X25519 Hybrid Key Exchange</span>
          </div>
        </div>

        <!-- Browser Console (WebSocket proxy) -->
        <div class="bg-gray-900 rounded-lg p-4">
          <div class="text-xs text-gray-500 uppercase tracking-wider mb-2">Browser Console</div>
          <button
            on:click={openNoVncWindow}
            class="w-full px-4 py-3 bg-quantum-600 hover:bg-quantum-500 text-white rounded-lg text-sm font-medium transition-colors flex items-center justify-center gap-2"
          >
            <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
              <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M9.75 17L9 20l-1 1h8l-1-1-.75-3M3 13h18M5 17h14a2 2 0 002-2V5a2 2 0 00-2-2H5a2 2 0 00-2 2v10a2 2 0 002 2z" />
            </svg>
            Open noVNC in Browser
          </button>
          <p class="text-xs text-gray-500 mt-2">
            WebSocket proxy through QuantaCenter (PQC-TLS protected).
          </p>
        </div>

        <!-- Connection details -->
        <div class="text-xs text-gray-500 border-t border-gray-700 pt-3">
          <div class="flex justify-between">
            <span>VM ID:</span>
            <span class="text-gray-400 font-mono">{info.vm_id.slice(0, 8)}...</span>
          </div>
          <div class="flex justify-between mt-1">
            <span>Host:</span>
            <span class="text-gray-400">{info.host}</span>
          </div>
          <div class="flex justify-between mt-1">
            <span>VNC Port:</span>
            <span class="text-gray-400">{info.vnc_port}</span>
          </div>
          <div class="flex justify-between mt-1">
            <span>WebSocket Proxy:</span>
            <span class="text-gray-400 font-mono">{info.websocket_url}</span>
          </div>
        </div>
      </div>
    {/if}

    <div class="flex justify-end mt-6">
      {#if onClose}
        <button on:click={onClose} class="px-4 py-2 bg-gray-700 hover:bg-gray-600 text-white rounded text-sm transition-colors">
          Close
        </button>
      {/if}
    </div>
  </div>
</div>
