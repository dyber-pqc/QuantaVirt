// ===========================================================================
// QuantaVirt GUI — VM console connections for noVNC
// File: tools/quantavirt-gui/src/lib/api/console.ts
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================

import { createConsoleTicket, getBaseUrl, isTauri, openDesktopConsole } from './client';

/**
 * A console in the desktop app, with as much of WebSocket's interface as
 * noVNC uses. The connection itself is made by the app
 * (src-tauri/src/console.rs), because the webview cannot reach QuantaCenter.
 */
class DesktopConsole {
  binaryType = 'arraybuffer';
  protocol = '';
  readyState: 'connecting' | 'open' | 'closing' | 'closed' = 'connecting';
  onopen: ((e: Event) => void) | null = null;
  onmessage: ((e: MessageEvent) => void) | null = null;
  onerror: ((e: Event) => void) | null = null;
  onclose: ((e: CloseEvent) => void) | null = null;

  private id: number | null = null;
  /** Arrived before noVNC was told that the console is open. */
  private early: ArrayBuffer[] = [];
  private outgoing: Uint8Array[] = [];
  private sending = false;

  constructor(vmId: string, private failed: (reason: string) => void) {
    this.open(vmId);
  }

  private async open(vmId: string) {
    try {
      const { Channel } = await import('@tauri-apps/api/core');
      const events = new Channel<ArrayBuffer | { closed: string }>((e) => {
        if (e instanceof ArrayBuffer) this.receive(e);
        else this.ended(e.closed);
      });
      this.id = await openDesktopConsole(vmId, events);
    } catch (e: any) {
      this.ended(e?.message || 'The console could not be opened');
      return;
    }
    if (this.readyState !== 'connecting') {
      // Closed in the meantime.
      this.release();
      return;
    }
    this.readyState = 'open';
    this.onopen?.(new Event('open'));
    for (const data of this.early.splice(0)) this.receive(data);
  }

  private receive(data: ArrayBuffer) {
    if (this.readyState === 'connecting') this.early.push(data);
    else if (this.readyState === 'open') this.onmessage?.(new MessageEvent('message', { data }));
  }

  private ended(reason: string) {
    if (this.readyState === 'closed') return;
    const wanted = this.readyState === 'closing';
    this.readyState = 'closed';
    if (!wanted && reason) this.failed(reason);
    this.onclose?.(new CloseEvent('close', { code: wanted ? 1000 : 1006, wasClean: wanted }));
  }

  private async release() {
    if (this.id === null) return;
    const { invoke } = await import('@tauri-apps/api/core');
    await invoke('console_close', { id: this.id }).catch(() => {});
  }

  send(data: Uint8Array) {
    // noVNC reuses its buffer as soon as this returns.
    this.outgoing.push(data.slice());
    this.flush();
  }

  /** One call at a time: concurrent ones could overtake each other. */
  private async flush() {
    if (this.sending) return;
    this.sending = true;
    try {
      const { invoke } = await import('@tauri-apps/api/core');
      while (this.outgoing.length && this.readyState === 'open') {
        const parts = this.outgoing.splice(0);
        const all = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
        let at = 0;
        for (const p of parts) {
          all.set(p, at);
          at += p.length;
        }
        await invoke('console_send', all, { headers: { 'session-id': String(this.id) } });
      }
    } catch (e: any) {
      this.ended(e?.message || String(e));
    } finally {
      this.sending = false;
    }
  }

  close() {
    if (this.readyState === 'closing' || this.readyState === 'closed') return;
    this.readyState = 'closing';
    this.release();
    // As with a WebSocket, onclose comes after close() has returned.
    setTimeout(() => this.ended(''), 0);
  }
}

/**
 * Connect to a VM's console. Returns what noVNC takes as its connection;
 * `failed` is told why if the connection breaks, where that is known.
 */
export async function connectConsole(
  vmId: string,
  failed: (reason: string) => void
): Promise<WebSocket | DesktopConsole> {
  if (isTauri()) return new DesktopConsole(vmId, failed);
  // Browsers cannot send an Authorization header on a WebSocket: this one is
  // authenticated by a single-use ticket valid for 30 seconds, never by the
  // login token.
  const { websocket_path } = await createConsoleTicket(vmId);
  const url = new URL(websocket_path, getBaseUrl() || window.location.href);
  url.protocol = url.protocol === 'https:' ? 'wss:' : 'ws:';
  return new WebSocket(url);
}
