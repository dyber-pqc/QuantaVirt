<script lang="ts">
  import { onMount } from 'svelte';
  import { Server, HardDrive, Monitor, ChevronRight, ChevronDown, Database, Shield, Settings, Network, HeartPulse, Bell, BarChart3, Image, ShieldAlert, Layers, Globe, UserCheck } from 'lucide-svelte';
  import { listHosts, listVms } from '$lib/api/client';
  import type { HostInfo, VmInfo } from '$lib/api/client';
  import { selection, expandedNodes, selectNode, toggleExpand } from '$lib/stores/navigation';

  let hosts: HostInfo[] = [];
  let vms: VmInfo[] = [];
  let error = '';

  // Refresh data periodically
  async function loadTree() {
    try {
      [hosts, vms] = await Promise.all([listHosts(), listVms()]);
      error = '';
    } catch (e: any) {
      error = e.message || 'Connection failed';
    }
  }

  onMount(() => {
    loadTree();
    const interval = setInterval(loadTree, 15000);
    return () => clearInterval(interval);
  });

  // Group VMs by host
  $: vmsByHost = vms.reduce((acc, vm) => {
    const hostId = vm.host_id || '__unassigned__';
    if (!acc[hostId]) acc[hostId] = [];
    acc[hostId].push(vm);
    return acc;
  }, {} as Record<string, VmInfo[]>);

  $: unassignedVms = vmsByHost['__unassigned__'] || [];

  $: isExpanded = (id: string) => $expandedNodes.has(id);
  $: isSelected = (type: string, id: string | null) =>
    $selection.type === type && $selection.id === id;

  function statusClass(state: string): string {
    if (state === 'running' || state === 'online') return 'running';
    if (state === 'stopped') return 'stopped';
    if (state === 'offline' || state === 'failed') return 'offline';
    if (state === 'maintenance') return 'maintenance';
    return 'stopped';
  }

  function vmStatusIcon(state: string): string {
    if (state === 'running') return 'text-green-400';
    if (state === 'stopped') return 'text-gray-500';
    if (state === 'failed' || state === 'error') return 'text-red-400';
    return 'text-gray-500';
  }

  function hostStatusIcon(state: string): string {
    if (state === 'online') return 'text-green-400';
    if (state === 'offline') return 'text-red-400';
    if (state === 'maintenance') return 'text-yellow-400';
    return 'text-gray-500';
  }

  $: runningCount = vms.filter(v => v.state === 'running').length;
  $: onlineCount = hosts.filter(h => h.state === 'online').length;
</script>

<aside class="w-60 bg-pve-sidebar border-r border-pve-sidebar-border flex flex-col h-full overflow-hidden">
  <!-- Logo / Title -->
  <div class="px-3 py-2.5 border-b border-pve-sidebar-border flex items-center gap-2">
    <div class="w-6 h-6 rounded bg-quantum-600 flex items-center justify-center">
      <span class="text-white text-xs font-bold">Q</span>
    </div>
    <div>
      <div class="text-sm font-semibold text-white leading-tight">QuantaVirt</div>
      <div class="text-2xs text-pve-text-muted leading-tight">Server Virtualization</div>
    </div>
  </div>

  <!-- Search -->
  <div class="px-2 py-1.5 border-b border-pve-sidebar-border">
    <input
      type="search"
      placeholder="Search..."
      class="w-full bg-gray-800 border border-pve-border text-xs text-pve-text-primary rounded px-2 py-1 placeholder-pve-text-muted focus:outline-none focus:ring-1 focus:ring-quantum-500"
    />
  </div>

  <!-- Tree -->
  <nav class="flex-1 overflow-y-auto py-1 px-1">
    {#if error}
      <div class="px-2 py-2 text-2xs text-red-400">{error}</div>
    {/if}

    <!-- Datacenter (root node) -->
    <div
      class="tree-item"
      class:active={isSelected('datacenter', null)}
      on:click={() => selectNode('datacenter', null, 'Datacenter')}
      on:keydown={(e) => e.key === 'Enter' && selectNode('datacenter', null, 'Datacenter')}
      role="treeitem"
      tabindex="0"
    >
      <button
        class="w-3 h-3 flex items-center justify-center flex-shrink-0 text-pve-text-muted hover:text-pve-text-primary"
        on:click|stopPropagation={() => toggleExpand('datacenter')}
      >
        {#if isExpanded('datacenter')}
          <ChevronDown size={10} />
        {:else}
          <ChevronRight size={10} />
        {/if}
      </button>
      <Database size={14} class="text-quantum-400 flex-shrink-0" />
      <span class="truncate">Datacenter</span>
      <span class="ml-auto text-2xs text-pve-text-muted">{onlineCount}/{hosts.length}</span>
    </div>

    {#if isExpanded('datacenter')}
      <!-- Host nodes -->
      {#each hosts as host (host.id)}
        <div class="ml-3">
          <div
            class="tree-item"
            class:active={isSelected('node', host.id)}
            on:click={() => selectNode('node', host.id, host.name)}
            on:keydown={(e) => e.key === 'Enter' && selectNode('node', host.id, host.name)}
            role="treeitem"
            tabindex="0"
          >
            <button
              class="w-3 h-3 flex items-center justify-center flex-shrink-0 text-pve-text-muted hover:text-pve-text-primary"
              on:click|stopPropagation={() => toggleExpand(host.id)}
            >
              {#if (vmsByHost[host.id] || []).length > 0}
                {#if isExpanded(host.id)}
                  <ChevronDown size={10} />
                {:else}
                  <ChevronRight size={10} />
                {/if}
              {:else}
                <span class="w-2.5"></span>
              {/if}
            </button>
            <Monitor size={14} class="{hostStatusIcon(host.state)} flex-shrink-0" />
            <span class="truncate">{host.name}</span>
            <span class="status-dot {statusClass(host.state)} ml-auto"></span>
          </div>

          <!-- VMs under this host -->
          {#if isExpanded(host.id)}
            {#each (vmsByHost[host.id] || []) as vm (vm.id)}
              <div class="ml-4">
                <div
                  class="tree-item"
                  class:active={isSelected('vm', vm.id)}
                  on:click={() => selectNode('vm', vm.id, vm.name, host.id)}
                  on:keydown={(e) => e.key === 'Enter' && selectNode('vm', vm.id, vm.name, host.id)}
                  role="treeitem"
                  tabindex="0"
                >
                  <span class="w-3 flex-shrink-0"></span>
                  <Server size={13} class="{vmStatusIcon(vm.state)} flex-shrink-0" />
                  <span class="truncate">{vm.name}</span>
                  <span class="status-dot {statusClass(vm.state)} ml-auto"></span>
                </div>
              </div>
            {/each}
          {/if}
        </div>
      {/each}

      <!-- Unassigned VMs -->
      {#if unassignedVms.length > 0}
        <div class="ml-3 mt-0.5">
          <div class="tree-item text-pve-text-muted italic">
            <span class="w-3 flex-shrink-0"></span>
            <Server size={14} class="text-gray-600 flex-shrink-0" />
            <span class="truncate">Unassigned ({unassignedVms.length})</span>
          </div>
          {#each unassignedVms as vm (vm.id)}
            <div class="ml-4">
              <div
                class="tree-item"
                class:active={isSelected('vm', vm.id)}
                on:click={() => selectNode('vm', vm.id, vm.name)}
                on:keydown={(e) => e.key === 'Enter' && selectNode('vm', vm.id, vm.name)}
                role="treeitem"
                tabindex="0"
              >
                <span class="w-3 flex-shrink-0"></span>
                <Server size={13} class="{vmStatusIcon(vm.state)} flex-shrink-0" />
                <span class="truncate">{vm.name}</span>
                <span class="status-dot {statusClass(vm.state)} ml-auto"></span>
              </div>
            </div>
          {/each}
        </div>
      {/if}
    {/if}

    <!-- Separator -->
    <div class="my-1.5 border-t border-pve-sidebar-border mx-1"></div>

    <!-- Static nav items -->
    <div
      class="tree-item"
      class:active={isSelected('storage', null)}
      on:click={() => selectNode('storage', null, 'Storage')}
      on:keydown={(e) => e.key === 'Enter' && selectNode('storage', null, 'Storage')}
      role="treeitem"
      tabindex="0"
    >
      <span class="w-3 flex-shrink-0"></span>
      <HardDrive size={14} class="text-pve-text-muted flex-shrink-0" />
      <span class="truncate">Storage</span>
    </div>

    <div
      class="tree-item"
      class:active={isSelected('network', null)}
      on:click={() => selectNode('network', null, 'Network')}
      on:keydown={(e) => e.key === 'Enter' && selectNode('network', null, 'Network')}
      role="treeitem"
      tabindex="0"
    >
      <span class="w-3 flex-shrink-0"></span>
      <Network size={14} class="text-pve-text-muted flex-shrink-0" />
      <span class="truncate">Network</span>
    </div>

    <div
      class="tree-item"
      class:active={isSelected('security', null)}
      on:click={() => selectNode('security', null, 'Security')}
      on:keydown={(e) => e.key === 'Enter' && selectNode('security', null, 'Security')}
      role="treeitem"
      tabindex="0"
    >
      <span class="w-3 flex-shrink-0"></span>
      <Shield size={14} class="text-pve-text-muted flex-shrink-0" />
      <span class="truncate">PQC Security</span>
    </div>

    <!-- Enterprise Features Separator -->
    <div class="my-1.5 border-t border-pve-sidebar-border mx-1"></div>
    <div class="px-2 py-0.5 text-2xs text-pve-text-muted uppercase tracking-wider font-medium">Enterprise</div>

    <div
      class="tree-item"
      class:active={isSelected('ha', null)}
      on:click={() => selectNode('ha', null, 'High Availability')}
      on:keydown={(e) => e.key === 'Enter' && selectNode('ha', null, 'High Availability')}
      role="treeitem"
      tabindex="0"
    >
      <span class="w-3 flex-shrink-0"></span>
      <HeartPulse size={14} class="text-pve-text-muted flex-shrink-0" />
      <span class="truncate">HA</span>
    </div>

    <div
      class="tree-item"
      class:active={isSelected('alerts', null)}
      on:click={() => selectNode('alerts', null, 'Alerts & Metrics')}
      on:keydown={(e) => e.key === 'Enter' && selectNode('alerts', null, 'Alerts & Metrics')}
      role="treeitem"
      tabindex="0"
    >
      <span class="w-3 flex-shrink-0"></span>
      <Bell size={14} class="text-pve-text-muted flex-shrink-0" />
      <span class="truncate">Alerts</span>
    </div>

    <div
      class="tree-item"
      class:active={isSelected('drs', null)}
      on:click={() => selectNode('drs', null, 'DRS')}
      on:keydown={(e) => e.key === 'Enter' && selectNode('drs', null, 'DRS')}
      role="treeitem"
      tabindex="0"
    >
      <span class="w-3 flex-shrink-0"></span>
      <BarChart3 size={14} class="text-pve-text-muted flex-shrink-0" />
      <span class="truncate">DRS</span>
    </div>

    <div
      class="tree-item"
      class:active={isSelected('images', null)}
      on:click={() => selectNode('images', null, 'Images')}
      on:keydown={(e) => e.key === 'Enter' && selectNode('images', null, 'Images')}
      role="treeitem"
      tabindex="0"
    >
      <span class="w-3 flex-shrink-0"></span>
      <Image size={14} class="text-pve-text-muted flex-shrink-0" />
      <span class="truncate">Images</span>
    </div>

    <div
      class="tree-item"
      class:active={isSelected('dr', null)}
      on:click={() => selectNode('dr', null, 'Site Recovery')}
      on:keydown={(e) => e.key === 'Enter' && selectNode('dr', null, 'Site Recovery')}
      role="treeitem"
      tabindex="0"
    >
      <span class="w-3 flex-shrink-0"></span>
      <ShieldAlert size={14} class="text-pve-text-muted flex-shrink-0" />
      <span class="truncate">Site Recovery</span>
    </div>

    <!-- Phase 3C: Platform Services -->
    <div class="my-1.5 border-t border-pve-sidebar-border mx-1"></div>
    <div class="px-2 py-0.5 text-2xs text-pve-text-muted uppercase tracking-wider font-medium">Platform</div>

    <div
      class="tree-item"
      class:active={isSelected('san', null)}
      on:click={() => selectNode('san', null, 'SAN')}
      on:keydown={(e) => e.key === 'Enter' && selectNode('san', null, 'SAN')}
      role="treeitem"
      tabindex="0"
    >
      <span class="w-3 flex-shrink-0"></span>
      <Layers size={14} class="text-pve-text-muted flex-shrink-0" />
      <span class="truncate">SAN</span>
    </div>

    <div
      class="tree-item"
      class:active={isSelected('sdn', null)}
      on:click={() => selectNode('sdn', null, 'SDN')}
      on:keydown={(e) => e.key === 'Enter' && selectNode('sdn', null, 'SDN')}
      role="treeitem"
      tabindex="0"
    >
      <span class="w-3 flex-shrink-0"></span>
      <Globe size={14} class="text-pve-text-muted flex-shrink-0" />
      <span class="truncate">SDN</span>
    </div>

    <div
      class="tree-item"
      class:active={isSelected('guest', null)}
      on:click={() => selectNode('guest', null, 'Guest Agents')}
      on:keydown={(e) => e.key === 'Enter' && selectNode('guest', null, 'Guest Agents')}
      role="treeitem"
      tabindex="0"
    >
      <span class="w-3 flex-shrink-0"></span>
      <UserCheck size={14} class="text-pve-text-muted flex-shrink-0" />
      <span class="truncate">Guest Agents</span>
    </div>

    <!-- Separator -->
    <div class="my-1.5 border-t border-pve-sidebar-border mx-1"></div>

    <div
      class="tree-item"
      class:active={isSelected('settings', null)}
      on:click={() => selectNode('settings', null, 'Settings')}
      on:keydown={(e) => e.key === 'Enter' && selectNode('settings', null, 'Settings')}
      role="treeitem"
      tabindex="0"
    >
      <span class="w-3 flex-shrink-0"></span>
      <Settings size={14} class="text-pve-text-muted flex-shrink-0" />
      <span class="truncate">Settings</span>
    </div>
  </nav>

  <!-- Footer status -->
  <div class="px-3 py-2 border-t border-pve-sidebar-border">
    <div class="flex items-center gap-1.5">
      <span class="status-dot running"></span>
      <span class="text-2xs text-pve-text-muted">PQC-TLS 1.3 Active</span>
    </div>
    <div class="text-2xs text-pve-text-muted mt-0.5">
      {hosts.length} node{hosts.length !== 1 ? 's' : ''} | {runningCount} VM{runningCount !== 1 ? 's' : ''} running
    </div>
  </div>
</aside>
