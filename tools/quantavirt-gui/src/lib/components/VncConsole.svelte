<!--
  QuantaVirt GUI — VM Console
  File: tools/quantavirt-gui/src/lib/components/VncConsole.svelte
  Copyright (c) 2024 Dyber, Inc.
  SPDX-License-Identifier: Apache-2.0 OR GPL-2.0

  Shows a running VM's screen over the whole window and sends it the keyboard
  and mouse, with noVNC. QuantaCenter relays the connection to the VM's host
  (see $lib/api/console.ts); the VM's VNC server itself listens only there.
-->

<script lang="ts">
  import { onDestroy, onMount } from 'svelte';
  import type RFB from '@novnc/novnc/lib/rfb';
  import { getVmConsoleInfo } from '$lib/api/client';
  import { connectConsole } from '$lib/api/console';

  export let vmId: string;
  export let vmName: string = '';
  export let onClose: (() => void) | undefined = undefined;

  let screen: HTMLDivElement;
  let rfb: RFB | null = null;
  let state: 'connecting' | 'connected' | 'closed' = 'connecting';
  let error = '';
  let gone = false;

  onMount(connect);
  onDestroy(() => {
    gone = true;
    rfb?.disconnect();
  });

  async function connect() {
    state = 'connecting';
    error = '';
    try {
      // Also says why, if the VM has no console now (it is stopped, ...).
      const info = await getVmConsoleInfo(vmId);
      vmName = info.vm_name;
      const { default: Rfb } = await import('@novnc/novnc/lib/rfb');
      const connection = await connectConsole(vmId, (reason) => (error = reason));
      if (gone) {
        connection.close();
        return;
      }
      const view = new Rfb(screen, connection);
      rfb = view;
      view.scaleViewport = true;
      view.background = '#000';
      view.addEventListener('connect', () => {
        state = 'connected';
        view.focus();
      });
      view.addEventListener('disconnect', (e) => {
        if (rfb !== view) return;
        rfb = null;
        state = 'closed';
        if (!(e as CustomEvent).detail.clean) error ||= 'The connection was lost';
      });
      view.addEventListener('securityfailure', (e) => {
        error = (e as CustomEvent).detail.reason || 'The VM refused the console';
      });
    } catch (e: any) {
      state = 'closed';
      error = e?.message || 'The console could not be opened';
    }
  }

  function sendCtrlAltDel() {
    rfb?.sendCtrlAltDel();
    rfb?.focus();
  }
</script>

<div class="fixed inset-0 z-50 flex flex-col bg-black" role="dialog" aria-modal="true" aria-label="VM console">
  <div class="flex items-center gap-3 px-3 py-2 bg-pve-bg-card border-b border-pve-border text-xs">
    <span class="font-semibold text-white truncate">{vmName || vmId}</span>
    <span id="console-state" class={state === 'connected' ? 'text-green-400' : 'text-pve-text-muted'}>
      {state === 'connected' ? 'Connected' : state === 'connecting' ? 'Connecting...' : 'Disconnected'}
    </span>
    <span class="flex-1"></span>
    {#if state === 'closed'}
      <button class="pve-btn-default" on:click={connect}>Reconnect</button>
    {/if}
    <button class="pve-btn-default" disabled={state !== 'connected'} on:click={sendCtrlAltDel}>Ctrl+Alt+Del</button>
    <button class="pve-btn-default" on:click={() => onClose?.()}>Close</button>
  </div>
  {#if error}
    <div class="bg-red-900/60 border-b border-red-800 px-3 py-2 text-red-200 text-xs" role="alert">{error}</div>
  {/if}
  <div id="console-screen" class="flex-1 min-h-0" bind:this={screen}></div>
</div>
