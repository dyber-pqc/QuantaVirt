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
  import { getVmConsoleInfo, createConsoleTicket, isTauri } from '$lib/api/client';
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

  async function openNoVncWindow() {
    if (!info) return;
    if (isTauri()) {
      // noVNC would open a WebSocket from the webview, which cannot reach
      // QuantaCenter (see src-tauri/src/commands.rs).
      error = 'The VM console is not supported in the desktop app yet.';
      return;
    }
    // Open the window now, while the click still counts as a user gesture
    // (popup blockers), then point it at noVNC once the ticket arrives.
    const win = window.open('about:blank', `vnc-${vmId}`, 'width=1280,height=800,menubar=no,toolbar=no');
    try {
      // Browsers cannot send an Authorization header on a WebSocket: the
      // console WebSocket is authenticated by a single-use ticket valid for
      // 30 seconds, never by the login token.
      const t = await createConsoleTicket(vmId);
      const wsPath = t.websocket_path.replace(/^\//, '');
      const noVncUrl = `/novnc/vnc.html?autoconnect=true&resize=scale&path=${encodeURIComponent(wsPath)}`;
      if (win) {
        win.location.href = noVncUrl;
      } else {
        window.open(noVncUrl, `vnc-${vmId}`, 'width=1280,height=800,menubar=no,toolbar=no');
      }
    } catch (e: any) {
      win?.close();
      error = e.message || 'Failed to open the console';
    }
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

        <!-- Host VNC is local only -->
        <p class="text-xs text-gray-500">
          The VM's VNC server listens only on its host (127.0.0.1:{info.vnc_port}), so VNC
          clients cannot connect to it directly. Use the browser console, which QuantaCenter
          relays through the host agent's authenticated TLS connection.
        </p>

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
            <span>VNC Port (host-local):</span>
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
