<script lang="ts">
  import { onMount } from 'svelte';
  import {
    listGuestAgents, getGuestAgent, guestShutdown, guestExec,
    guestFreezeFs, guestThawFs, guestInfo,
  } from '$lib/api/client';
  import type { GuestAgentInfo, GuestDetailInfo } from '$lib/api/client';
  import { activeTab } from '$lib/stores/navigation';

  let agents: GuestAgentInfo[] = [];
  let error = '';
  let selectedAgent: GuestAgentInfo | null = null;
  let detailInfo: GuestDetailInfo | null = null;

  // Exec dialog
  let showExec = false;
  let execVmId = '';
  let execCommand = '';
  let execArgs = '';
  let execResult: { exit_code?: number; stdout?: string; stderr?: string } | null = null;
  let execRunning = false;

  // Action feedback
  let actionMsg = '';
  let actionType: 'success' | 'error' = 'success';

  async function load() {
    try {
      agents = await listGuestAgents();
      error = '';
    } catch (e: any) {
      error = e.message || 'Failed to load guest agents';
    }
  }

  onMount(load);
  export function refresh() { load(); }

  $: tab = $activeTab;

  $: connectedAgents = agents.filter(a => a.state === 'connected');
  $: disconnectedAgents = agents.filter(a => a.state !== 'connected');

  function formatTime(ts: string | null): string {
    if (!ts) return '-';
    try {
      const d = new Date(ts);
      return d.toLocaleString();
    } catch { return ts; }
  }

  function parseCapabilities(caps: string): string[] {
    if (!caps) return [];
    try { return JSON.parse(caps); } catch { return caps.split(',').map(c => c.trim()); }
  }

  function parseGuestInfo(info: string): Record<string, unknown> | null {
    if (!info) return null;
    try { return JSON.parse(info); } catch { return null; }
  }

  async function selectAgent(agent: GuestAgentInfo) {
    selectedAgent = agent;
    try {
      detailInfo = await guestInfo(agent.vm_id);
    } catch {
      detailInfo = null;
    }
  }

  async function handleShutdown(vmId: string, mode = 'graceful') {
    try {
      await guestShutdown(vmId);
      actionMsg = `Shutdown (${mode}) sent to ${vmId.slice(0, 8)}`;
      actionType = 'success';
      setTimeout(() => { actionMsg = ''; }, 3000);
      await load();
    } catch (e: any) {
      actionMsg = e.message;
      actionType = 'error';
    }
  }

  async function handleFreeze(vmId: string) {
    try {
      await guestFreezeFs(vmId);
      actionMsg = `Filesystem freeze sent to ${vmId.slice(0, 8)}`;
      actionType = 'success';
      setTimeout(() => { actionMsg = ''; }, 3000);
    } catch (e: any) {
      actionMsg = e.message;
      actionType = 'error';
    }
  }

  async function handleThaw(vmId: string) {
    try {
      await guestThawFs(vmId);
      actionMsg = `Filesystem thaw sent to ${vmId.slice(0, 8)}`;
      actionType = 'success';
      setTimeout(() => { actionMsg = ''; }, 3000);
    } catch (e: any) {
      actionMsg = e.message;
      actionType = 'error';
    }
  }

  async function handleExec() {
    if (!execVmId || !execCommand.trim()) return;
    execRunning = true;
    execResult = null;
    try {
      const args = execArgs.trim() ? execArgs.trim().split(/\s+/) : [];
      const result = await guestExec(execVmId, execCommand.trim(), args);
      execResult = result as { exit_code?: number; stdout?: string; stderr?: string };
    } catch (e: any) {
      execResult = { exit_code: -1, stderr: e.message };
    }
    execRunning = false;
  }

  function openExec(vmId: string) {
    execVmId = vmId;
    execCommand = '';
    execArgs = '';
    execResult = null;
    showExec = true;
  }

  const tabs = [
    { id: 'summary', label: 'Overview' },
    { id: 'agents', label: 'Agents' },
    { id: 'exec', label: 'Remote Exec' },
  ];
</script>

<!-- Tab bar -->
<div class="tab-bar flex-shrink-0">
  {#each tabs as t}
    <button class="tab-item" class:active={tab === t.id} on:click={() => activeTab.set(t.id)}>
      {t.label}
    </button>
  {/each}
</div>

<!-- Content -->
<div class="flex-1 overflow-y-auto p-4">
  {#if error}
    <div class="bg-red-900/40 border border-red-800 rounded p-3 mb-4">
      <p class="text-red-300 text-xs">{error}</p>
    </div>
  {/if}

  {#if actionMsg}
    <div class="rounded p-2 mb-3 text-xs {actionType === 'success' ? 'bg-green-900/40 border border-green-800 text-green-300' : 'bg-red-900/40 border border-red-800 text-red-300'}">
      {actionMsg}
    </div>
  {/if}

  {#if tab === 'summary'}
    <!-- Stats cards -->
    <div class="grid grid-cols-2 lg:grid-cols-4 gap-3 mb-4">
      <div class="bg-pve-bg-card rounded p-3 border border-pve-border">
        <div class="text-2xs text-pve-text-muted uppercase tracking-wide mb-1">Total Agents</div>
        <div class="text-lg font-bold text-white">{agents.length}</div>
        <div class="text-2xs text-pve-text-muted">registered</div>
      </div>
      <div class="bg-pve-bg-card rounded p-3 border border-pve-border">
        <div class="text-2xs text-pve-text-muted uppercase tracking-wide mb-1">Connected</div>
        <div class="text-lg font-bold text-green-400">{connectedAgents.length}</div>
        <div class="text-2xs text-pve-text-muted">online now</div>
      </div>
      <div class="bg-pve-bg-card rounded p-3 border border-pve-border">
        <div class="text-2xs text-pve-text-muted uppercase tracking-wide mb-1">Disconnected</div>
        <div class="text-lg font-bold {disconnectedAgents.length > 0 ? 'text-yellow-400' : 'text-pve-text-muted'}">{disconnectedAgents.length}</div>
        <div class="text-2xs text-pve-text-muted">offline</div>
      </div>
      <div class="bg-pve-bg-card rounded p-3 border border-pve-border">
        <div class="text-2xs text-pve-text-muted uppercase tracking-wide mb-1">Protocol</div>
        <div class="text-sm font-bold text-white">VirtIO</div>
        <div class="text-2xs text-pve-text-muted">Console Port 1</div>
      </div>
    </div>

    <!-- Guest Agent features -->
    <div class="grid grid-cols-1 lg:grid-cols-2 gap-4">
      <div class="bg-pve-bg-card rounded p-4 border border-pve-border">
        <h3 class="text-xs font-semibold text-white mb-3">Guest Agent Capabilities</h3>
        <div class="grid grid-cols-1 gap-y-2 text-xs">
          <div class="flex justify-between"><span class="text-pve-text-muted">Clean Shutdown</span><span class="text-green-400">Supported</span></div>
          <div class="flex justify-between"><span class="text-pve-text-muted">Reboot</span><span class="text-green-400">Supported</span></div>
          <div class="flex justify-between"><span class="text-pve-text-muted">Time Sync</span><span class="text-green-400">Supported</span></div>
          <div class="flex justify-between"><span class="text-pve-text-muted">Remote Exec</span><span class="text-green-400">Supported</span></div>
          <div class="flex justify-between"><span class="text-pve-text-muted">File Transfer</span><span class="text-green-400">Supported</span></div>
          <div class="flex justify-between"><span class="text-pve-text-muted">FS Freeze/Thaw</span><span class="text-green-400">Supported</span></div>
          <div class="flex justify-between"><span class="text-pve-text-muted">Network Info</span><span class="text-green-400">Supported</span></div>
          <div class="flex justify-between"><span class="text-pve-text-muted">Memory Stats</span><span class="text-green-400">Supported</span></div>
        </div>
      </div>

      <div class="bg-pve-bg-card rounded p-4 border border-pve-border">
        <h3 class="text-xs font-semibold text-white mb-3">Communication Protocol</h3>
        <div class="space-y-2 text-2xs font-mono text-pve-text-secondary">
          <div class="bg-gray-800 rounded p-2 border border-pve-border text-center">
            Host Agent &rarr; VirtIO Console Port 1
          </div>
          <div class="text-center text-pve-text-muted">&darr;</div>
          <div class="bg-gray-800 rounded p-2 border border-pve-border text-center">
            <span class="text-quantum-400">Length-Prefixed JSON</span> (6-byte header)
          </div>
          <div class="text-center text-pve-text-muted">&darr;</div>
          <div class="bg-gray-800 rounded p-2 border border-pve-border text-center">
            Guest Agent &rarr; <span class="text-green-400">Handler Dispatch</span>
          </div>
        </div>
      </div>
    </div>

  {:else if tab === 'agents'}
    <h3 class="text-xs font-semibold text-white mb-3">Registered Guest Agents</h3>

    <div class="bg-pve-bg-card rounded border border-pve-border overflow-hidden mb-3">
      <table class="w-full">
        <thead>
          <tr class="text-left text-2xs text-pve-text-muted border-b border-pve-border bg-pve-bg-card">
            <th class="px-3 py-2 font-medium">VM</th>
            <th class="px-3 py-2 font-medium">Hostname</th>
            <th class="px-3 py-2 font-medium">OS</th>
            <th class="px-3 py-2 font-medium">Version</th>
            <th class="px-3 py-2 font-medium">State</th>
            <th class="px-3 py-2 font-medium">Last Heartbeat</th>
            <th class="px-3 py-2 font-medium">Capabilities</th>
            <th class="px-3 py-2 font-medium text-right">Actions</th>
          </tr>
        </thead>
        <tbody>
          {#each agents as agent}
            {@const caps = parseCapabilities(agent.capabilities)}
            <tr
              class="border-b border-pve-border/50 hover:bg-pve-bg-card-hover text-xs cursor-pointer {selectedAgent?.vm_id === agent.vm_id ? 'bg-pve-bg-card-hover' : ''}"
              on:click={() => selectAgent(agent)}
            >
              <td class="px-3 py-2 text-white font-mono text-2xs">{agent.vm_id.slice(0, 12)}</td>
              <td class="px-3 py-2 text-white">{agent.hostname || '-'}</td>
              <td class="px-3 py-2 text-pve-text-secondary">{agent.os_name || agent.os_type || '-'}</td>
              <td class="px-3 py-2 text-pve-text-muted text-2xs">{agent.agent_version || '-'}</td>
              <td class="px-3 py-2">
                <span class="px-1.5 py-0.5 rounded text-2xs {agent.state === 'connected' ? 'bg-green-900 text-green-300' : agent.state === 'disconnected' ? 'bg-red-900 text-red-300' : 'bg-yellow-900 text-yellow-300'}">{agent.state}</span>
              </td>
              <td class="px-3 py-2 text-pve-text-muted text-2xs">{formatTime(agent.last_heartbeat)}</td>
              <td class="px-3 py-2">
                {#each caps.slice(0, 3) as cap}
                  <span class="inline-block px-1 py-0.5 bg-gray-700 rounded text-2xs text-pve-text-secondary mr-0.5">{cap}</span>
                {/each}
                {#if caps.length > 3}
                  <span class="text-2xs text-pve-text-muted">+{caps.length - 3}</span>
                {/if}
              </td>
              <td class="px-3 py-2 text-right whitespace-nowrap">
                {#if agent.state === 'connected'}
                  <button class="text-2xs text-yellow-400 hover:text-yellow-300 mr-1" on:click|stopPropagation={() => handleShutdown(agent.vm_id)}>Shutdown</button>
                  <button class="text-2xs text-blue-400 hover:text-blue-300 mr-1" on:click|stopPropagation={() => handleFreeze(agent.vm_id)}>Freeze</button>
                  <button class="text-2xs text-green-400 hover:text-green-300 mr-1" on:click|stopPropagation={() => handleThaw(agent.vm_id)}>Thaw</button>
                  <button class="text-2xs text-quantum-400 hover:text-quantum-300" on:click|stopPropagation={() => openExec(agent.vm_id)}>Exec</button>
                {/if}
              </td>
            </tr>
          {:else}
            <tr><td colspan="8" class="px-3 py-6 text-center text-pve-text-muted text-xs">No guest agents registered</td></tr>
          {/each}
        </tbody>
      </table>
    </div>

    <!-- Agent detail panel -->
    {#if selectedAgent}
      {@const info = parseGuestInfo(selectedAgent.guest_info)}
      <div class="bg-gray-800 rounded p-4 border border-pve-border">
        <div class="flex items-center justify-between mb-3">
          <h4 class="text-xs font-semibold text-white">Agent Details — {selectedAgent.hostname || selectedAgent.vm_id.slice(0, 12)}</h4>
          <button class="text-2xs text-pve-text-muted hover:text-white" on:click={() => selectedAgent = null}>Close</button>
        </div>
        <div class="grid grid-cols-2 gap-x-6 gap-y-2 text-xs">
          <div class="flex justify-between">
            <span class="text-pve-text-muted">VM ID</span>
            <span class="text-white font-mono text-2xs">{selectedAgent.vm_id}</span>
          </div>
          <div class="flex justify-between">
            <span class="text-pve-text-muted">Hostname</span>
            <span class="text-white">{selectedAgent.hostname || '-'}</span>
          </div>
          <div class="flex justify-between">
            <span class="text-pve-text-muted">OS Type</span>
            <span class="text-white">{selectedAgent.os_type || '-'}</span>
          </div>
          <div class="flex justify-between">
            <span class="text-pve-text-muted">OS Name</span>
            <span class="text-white">{selectedAgent.os_name || '-'}</span>
          </div>
          <div class="flex justify-between">
            <span class="text-pve-text-muted">Agent Version</span>
            <span class="text-white">{selectedAgent.agent_version || '-'}</span>
          </div>
          <div class="flex justify-between">
            <span class="text-pve-text-muted">State</span>
            <span class="{selectedAgent.state === 'connected' ? 'text-green-400' : 'text-red-400'}">{selectedAgent.state}</span>
          </div>
          <div class="flex justify-between">
            <span class="text-pve-text-muted">Last Heartbeat</span>
            <span class="text-white text-2xs">{formatTime(selectedAgent.last_heartbeat)}</span>
          </div>
        </div>

        {#if detailInfo}
          <div class="mt-3 pt-3 border-t border-pve-border">
            <h5 class="text-2xs text-pve-text-muted uppercase tracking-wide mb-2">Live Guest Info</h5>
            <div class="grid grid-cols-2 gap-x-6 gap-y-2 text-xs">
              {#if detailInfo.uptime_secs}
                <div class="flex justify-between">
                  <span class="text-pve-text-muted">Uptime</span>
                  <span class="text-white">{Math.floor(detailInfo.uptime_secs / 3600)}h {Math.floor((detailInfo.uptime_secs % 3600) / 60)}m</span>
                </div>
              {/if}
              {#if detailInfo.kernel_version}
                <div class="flex justify-between">
                  <span class="text-pve-text-muted">Kernel</span>
                  <span class="text-white text-2xs">{detailInfo.kernel_version}</span>
                </div>
              {/if}
              {#if detailInfo.memory_total_kb}
                <div class="flex justify-between">
                  <span class="text-pve-text-muted">Memory</span>
                  <span class="text-white">{Math.round(detailInfo.memory_total_kb / 1024)} MB total</span>
                </div>
              {/if}
              {#if detailInfo.memory_available_kb}
                <div class="flex justify-between">
                  <span class="text-pve-text-muted">Available</span>
                  <span class="text-white">{Math.round(detailInfo.memory_available_kb / 1024)} MB</span>
                </div>
              {/if}
            </div>
          </div>
        {/if}

        {#if info}
          <div class="mt-3 pt-3 border-t border-pve-border">
            <h5 class="text-2xs text-pve-text-muted uppercase tracking-wide mb-2">Raw Guest Info</h5>
            <pre class="bg-gray-900 rounded p-2 text-2xs text-pve-text-secondary overflow-x-auto max-h-32">{JSON.stringify(info, null, 2)}</pre>
          </div>
        {/if}

        <!-- Capabilities -->
        {#if parseCapabilities(selectedAgent.capabilities).length > 0}
          <div class="mt-3 pt-3 border-t border-pve-border">
            <h5 class="text-2xs text-pve-text-muted uppercase tracking-wide mb-2">Capabilities</h5>
            <div class="flex flex-wrap gap-1">
              {#each parseCapabilities(selectedAgent.capabilities) as cap}
                <span class="inline-block px-1.5 py-0.5 bg-quantum-900 text-quantum-300 rounded text-2xs">{cap}</span>
              {/each}
            </div>
          </div>
        {/if}
      </div>
    {/if}

    <!-- Inline exec dialog -->
    {#if showExec}
      <div class="bg-gray-800 rounded p-4 mt-3 border border-quantum-700">
        <div class="flex items-center justify-between mb-3">
          <h4 class="text-xs font-semibold text-white">Remote Execute — {execVmId.slice(0, 12)}</h4>
          <button class="text-2xs text-pve-text-muted hover:text-white" on:click={() => { showExec = false; execResult = null; }}>Close</button>
        </div>
        <div class="flex items-center gap-2 mb-2">
          <input type="text" bind:value={execCommand} placeholder="command (e.g. uname)"
            class="bg-gray-700 border border-pve-border text-pve-text-primary rounded px-2 py-1 text-xs flex-1 font-mono" />
          <input type="text" bind:value={execArgs} placeholder="args (e.g. -a)"
            class="bg-gray-700 border border-pve-border text-pve-text-primary rounded px-2 py-1 text-xs w-32 font-mono" />
          <button class="pve-btn bg-quantum-700 hover:bg-quantum-600 text-white"
            disabled={!execCommand.trim() || execRunning} on:click={handleExec}>
            {execRunning ? 'Running...' : 'Run'}
          </button>
        </div>
        {#if execResult}
          <div class="bg-gray-900 rounded p-2">
            <div class="flex items-center gap-2 mb-1 text-2xs">
              <span class="text-pve-text-muted">Exit code:</span>
              <span class="{execResult.exit_code === 0 ? 'text-green-400' : 'text-red-400'}">{execResult.exit_code}</span>
            </div>
            {#if execResult.stdout}
              <pre class="text-2xs text-pve-text-secondary font-mono whitespace-pre-wrap max-h-32 overflow-y-auto">{execResult.stdout}</pre>
            {/if}
            {#if execResult.stderr}
              <pre class="text-2xs text-red-400 font-mono whitespace-pre-wrap max-h-16 overflow-y-auto mt-1">{execResult.stderr}</pre>
            {/if}
          </div>
        {/if}
      </div>
    {/if}

  {:else if tab === 'exec'}
    <h3 class="text-xs font-semibold text-white mb-3">Remote Command Execution</h3>
    <p class="text-2xs text-pve-text-muted mb-4">
      Execute commands on VMs with a connected guest agent. Select a VM and enter a command to run.
    </p>

    <div class="bg-pve-bg-card rounded p-4 border border-pve-border mb-3">
      <div class="grid grid-cols-1 lg:grid-cols-4 gap-2 mb-3">
        <div class="lg:col-span-1">
          <label class="text-2xs text-pve-text-muted block mb-0.5">Target VM</label>
          <select bind:value={execVmId}
            class="w-full bg-gray-700 border border-pve-border text-pve-text-primary rounded px-2 py-1 text-xs">
            <option value="">Select VM...</option>
            {#each connectedAgents as agent}
              <option value={agent.vm_id}>{agent.hostname || agent.vm_id.slice(0, 12)}</option>
            {/each}
          </select>
        </div>
        <div class="lg:col-span-2">
          <label class="text-2xs text-pve-text-muted block mb-0.5">Command</label>
          <input type="text" bind:value={execCommand} placeholder="e.g. uptime, df -h, cat /etc/os-release"
            class="w-full bg-gray-700 border border-pve-border text-pve-text-primary rounded px-2 py-1 text-xs font-mono" />
        </div>
        <div>
          <label class="text-2xs text-pve-text-muted block mb-0.5">Arguments</label>
          <div class="flex items-center gap-1">
            <input type="text" bind:value={execArgs} placeholder="-a -l"
              class="w-full bg-gray-700 border border-pve-border text-pve-text-primary rounded px-2 py-1 text-xs font-mono" />
            <button class="pve-btn bg-quantum-700 hover:bg-quantum-600 text-white whitespace-nowrap"
              disabled={!execVmId || !execCommand.trim() || execRunning} on:click={handleExec}>
              {execRunning ? 'Running...' : 'Execute'}
            </button>
          </div>
        </div>
      </div>
    </div>

    <!-- Output -->
    {#if execResult}
      <div class="bg-pve-bg-card rounded border border-pve-border overflow-hidden">
        <div class="px-3 py-2 border-b border-pve-border flex items-center justify-between">
          <span class="text-xs text-white font-medium">Output</span>
          <span class="text-2xs {execResult.exit_code === 0 ? 'text-green-400' : 'text-red-400'}">
            exit {execResult.exit_code}
          </span>
        </div>
        <div class="p-3">
          {#if execResult.stdout}
            <pre class="text-xs text-pve-text-secondary font-mono whitespace-pre-wrap max-h-64 overflow-y-auto">{execResult.stdout}</pre>
          {/if}
          {#if execResult.stderr}
            <div class="mt-2 pt-2 border-t border-pve-border">
              <span class="text-2xs text-red-400 font-medium">stderr:</span>
              <pre class="text-xs text-red-300 font-mono whitespace-pre-wrap max-h-32 overflow-y-auto mt-1">{execResult.stderr}</pre>
            </div>
          {/if}
          {#if !execResult.stdout && !execResult.stderr}
            <p class="text-xs text-pve-text-muted">No output</p>
          {/if}
        </div>
      </div>
    {:else}
      <div class="bg-pve-bg-card rounded p-6 border border-pve-border text-center">
        <p class="text-pve-text-muted text-xs">Select a VM and execute a command to see output here</p>
      </div>
    {/if}
  {/if}
</div>
