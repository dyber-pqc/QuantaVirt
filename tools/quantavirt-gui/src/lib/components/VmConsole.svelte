<!--
  QuantaVirt GUI — VM Console Component
  File: tools/quantavirt-gui/src/lib/components/VmConsole.svelte
  Copyright (c) 2024 Dyber, Inc.
  SPDX-License-Identifier: Apache-2.0 OR GPL-2.0

  Terminal-based VM console using xterm.js over WebSocket.
  Connects to the QuantaCenter console proxy at:
    ws(s)://<api>/api/v1/vms/<vmId>/console
-->

<script lang="ts">
  import { onMount, onDestroy } from 'svelte';
  import { getToken } from '$lib/stores/auth';

  export let vmId: string;
  export let apiUrl: string = '';

  let terminalEl: HTMLDivElement;
  let terminal: any = null;
  let ws: WebSocket | null = null;
  let connected = false;
  let error: string | null = null;
  let fitAddon: any = null;

  async function initTerminal() {
    // Dynamic import of xterm.js (only loaded when console is opened)
    const { Terminal } = await import('xterm');
    const { FitAddon } = await import('xterm-addon-fit');

    terminal = new Terminal({
      cursorBlink: true,
      fontSize: 14,
      fontFamily: '"JetBrains Mono", "Fira Code", "Cascadia Code", monospace',
      theme: {
        background: '#1a1a2e',
        foreground: '#e0e0e0',
        cursor: '#00d4ff',
        selectionBackground: '#264f78',
      },
      scrollback: 10000,
    });

    fitAddon = new FitAddon();
    terminal.loadAddon(fitAddon);

    terminal.open(terminalEl);
    fitAddon.fit();

    terminal.writeln('\x1b[36mQuantaVirt VM Console\x1b[0m');
    terminal.writeln(`Connecting to VM ${vmId}...`);
    terminal.writeln('');

    // Connect WebSocket
    connectWs();

    // Handle terminal input -> WebSocket
    terminal.onData((data: string) => {
      if (ws && ws.readyState === WebSocket.OPEN) {
        ws.send(data);
      }
    });

    // Handle window resize
    window.addEventListener('resize', handleResize);
  }

  function connectWs() {
    const wsProtocol = apiUrl.startsWith('https') ? 'wss' : 'ws';
    const wsBase = apiUrl.replace(/^https?/, wsProtocol);
    const token = getToken();
    const wsUrl = `${wsBase}/api/v1/vms/${vmId}/console${token ? `?token=${token}` : ''}`;

    try {
      ws = new WebSocket(wsUrl);

      ws.onopen = () => {
        connected = true;
        error = null;
        terminal?.writeln('\x1b[32mConnected\x1b[0m');
        terminal?.writeln('');

        // Send terminal size
        if (terminal) {
          const dims = { cols: terminal.cols, rows: terminal.rows };
          ws?.send(JSON.stringify({ type: 'resize', ...dims }));
        }
      };

      ws.onmessage = (event) => {
        if (terminal && typeof event.data === 'string') {
          terminal.write(event.data);
        }
      };

      ws.onclose = (event) => {
        connected = false;
        if (terminal) {
          terminal.writeln('');
          terminal.writeln(`\x1b[33mDisconnected (code: ${event.code})\x1b[0m`);
          if (event.reason) {
            terminal.writeln(`Reason: ${event.reason}`);
          }
        }
      };

      ws.onerror = () => {
        error = 'WebSocket connection failed';
        if (terminal) {
          terminal.writeln('\x1b[31mConnection error\x1b[0m');
        }
      };
    } catch (err) {
      error = 'Failed to create WebSocket connection';
    }
  }

  function handleResize() {
    if (fitAddon) {
      fitAddon.fit();
    }
    if (ws && ws.readyState === WebSocket.OPEN && terminal) {
      ws.send(JSON.stringify({
        type: 'resize',
        cols: terminal.cols,
        rows: terminal.rows,
      }));
    }
  }

  function disconnect() {
    if (ws) {
      ws.close(1000, 'User disconnected');
      ws = null;
    }
    connected = false;
  }

  function reconnect() {
    disconnect();
    if (terminal) {
      terminal.clear();
      terminal.writeln('\x1b[36mReconnecting...\x1b[0m');
    }
    connectWs();
  }

  onMount(() => {
    initTerminal();
  });

  onDestroy(() => {
    window.removeEventListener('resize', handleResize);
    disconnect();
    if (terminal) {
      terminal.dispose();
      terminal = null;
    }
  });
</script>

<div class="vm-console">
  <div class="console-toolbar">
    <span class="console-title">Console: VM {vmId}</span>
    <span class="console-status" class:connected class:disconnected={!connected}>
      {connected ? 'Connected' : 'Disconnected'}
    </span>
    <div class="console-actions">
      {#if connected}
        <button on:click={disconnect} class="btn-disconnect">Disconnect</button>
      {:else}
        <button on:click={reconnect} class="btn-reconnect">Reconnect</button>
      {/if}
    </div>
  </div>

  {#if error}
    <div class="console-error">{error}</div>
  {/if}

  <div class="terminal-container" bind:this={terminalEl}></div>
</div>

<style>
  .vm-console {
    display: flex;
    flex-direction: column;
    height: 100%;
    background: #1a1a2e;
    border-radius: 8px;
    overflow: hidden;
  }

  .console-toolbar {
    display: flex;
    align-items: center;
    gap: 12px;
    padding: 8px 12px;
    background: #16213e;
    border-bottom: 1px solid #0f3460;
  }

  .console-title {
    font-size: 13px;
    font-weight: 600;
    color: #e0e0e0;
  }

  .console-status {
    font-size: 12px;
    padding: 2px 8px;
    border-radius: 4px;
  }

  .console-status.connected {
    background: #1b4332;
    color: #52b788;
  }

  .console-status.disconnected {
    background: #3d0000;
    color: #ff6b6b;
  }

  .console-actions {
    margin-left: auto;
  }

  .console-actions button {
    padding: 4px 12px;
    border: none;
    border-radius: 4px;
    font-size: 12px;
    cursor: pointer;
  }

  .btn-disconnect {
    background: #c0392b;
    color: white;
  }

  .btn-reconnect {
    background: #2980b9;
    color: white;
  }

  .console-error {
    padding: 8px 12px;
    background: #3d0000;
    color: #ff6b6b;
    font-size: 12px;
  }

  .terminal-container {
    flex: 1;
    padding: 4px;
  }

  .terminal-container :global(.xterm) {
    height: 100%;
  }
</style>
