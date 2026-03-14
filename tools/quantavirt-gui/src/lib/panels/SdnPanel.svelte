<script lang="ts">
  import { onMount } from 'svelte';
  import {
    getSdnStatus, listSdnNetworks, listSecurityGroups, listSdnPorts,
    createSdnNetwork, deleteSdnNetwork,
    createSdnPort, deleteSdnPort,
    createSecurityGroup, deleteSecurityGroup,
    listFirewallRules, createFirewallRule, deleteFirewallRule,
  } from '$lib/api/client';
  import type { SdnStatus, SdnNetwork, SecurityGroup, SdnPort, FirewallRule } from '$lib/api/client';
  import { activeTab } from '$lib/stores/navigation';

  let status: SdnStatus | null = null;
  let networks: SdnNetwork[] = [];
  let securityGroups: SecurityGroup[] = [];
  let ports: SdnPort[] = [];
  let error = '';

  // Create network dialog
  let showCreateNet = false;
  let newNetName = '';
  let newNetVni = 100;
  let newNetSubnet = '10.0.0.0/24';
  let newNetGateway = '10.0.0.1';

  // Create SG dialog
  let showCreateSg = false;
  let newSgName = '';
  let newSgNetworkId = '';
  let newSgDescription = '';

  // Firewall rules viewer
  let selectedSgId = '';
  let selectedSgName = '';
  let fwRules: FirewallRule[] = [];
  let showRules = false;

  // Add rule dialog
  let showAddRule = false;
  let ruleDirection = 'ingress';
  let ruleAction = 'allow';
  let ruleProtocol = 'tcp';
  let rulePortMin: number | undefined;
  let rulePortMax: number | undefined;

  // Create port dialog
  let showCreatePort = false;
  let portNetworkId = '';
  let portVmId = '';
  let portMac = '';
  let portHostId = '';
  let portIp = '';

  async function load() {
    try {
      [status, networks, securityGroups, ports] = await Promise.all([
        getSdnStatus(),
        listSdnNetworks(),
        listSecurityGroups(),
        listSdnPorts(),
      ]);
      error = '';
    } catch (e: any) {
      error = e.message || 'Failed to load SDN data';
    }
  }

  onMount(load);
  export function refresh() { load(); }

  $: tab = $activeTab;
  $: portsByNetwork = ports.reduce((acc, p) => {
    if (!acc[p.network_id]) acc[p.network_id] = [];
    acc[p.network_id].push(p);
    return acc;
  }, {} as Record<string, SdnPort[]>);

  function netName(id: string): string {
    const n = networks.find(n => n.id === id);
    return n ? n.name : id.slice(0, 8);
  }

  async function handleCreateNetwork() {
    if (!newNetName.trim() || !newNetSubnet.trim()) return;
    try {
      await createSdnNetwork(newNetName.trim(), newNetVni, newNetSubnet.trim(), newNetGateway.trim() || undefined);
      newNetName = ''; newNetVni = 100; newNetSubnet = '10.0.0.0/24'; newNetGateway = '10.0.0.1';
      showCreateNet = false;
      await load();
    } catch (e: any) { error = e.message; }
  }

  async function handleDeleteNetwork(id: string, name: string) {
    if (!confirm(`Delete network "${name}"? All ports and SGs will be removed.`)) return;
    try {
      await deleteSdnNetwork(id);
      await load();
    } catch (e: any) { error = e.message; }
  }

  async function handleCreateSg() {
    if (!newSgName.trim() || !newSgNetworkId) return;
    try {
      await createSecurityGroup(newSgName.trim(), newSgNetworkId, newSgDescription.trim());
      newSgName = ''; newSgNetworkId = ''; newSgDescription = '';
      showCreateSg = false;
      await load();
    } catch (e: any) { error = e.message; }
  }

  async function handleDeleteSg(id: string, name: string) {
    if (!confirm(`Delete security group "${name}"?`)) return;
    try {
      await deleteSecurityGroup(id);
      if (selectedSgId === id) { showRules = false; selectedSgId = ''; }
      await load();
    } catch (e: any) { error = e.message; }
  }

  async function viewFwRules(sgId: string, sgName: string) {
    try {
      fwRules = await listFirewallRules(sgId);
      selectedSgId = sgId;
      selectedSgName = sgName;
      showRules = true;
    } catch (e: any) { error = e.message; }
  }

  async function handleAddRule() {
    if (!selectedSgId) return;
    try {
      await createFirewallRule(selectedSgId, ruleDirection, ruleAction, ruleProtocol, rulePortMin, rulePortMax);
      showAddRule = false;
      fwRules = await listFirewallRules(selectedSgId);
    } catch (e: any) { error = e.message; }
  }

  async function handleDeleteRule(ruleId: string) {
    try {
      await deleteFirewallRule(ruleId);
      fwRules = await listFirewallRules(selectedSgId);
    } catch (e: any) { error = e.message; }
  }

  async function handleCreatePort() {
    if (!portNetworkId || !portVmId.trim() || !portMac.trim() || !portHostId.trim()) return;
    try {
      await createSdnPort(portNetworkId, portVmId.trim(), portMac.trim(), portHostId.trim(), portIp.trim() || undefined);
      portNetworkId = ''; portVmId = ''; portMac = ''; portHostId = ''; portIp = '';
      showCreatePort = false;
      await load();
    } catch (e: any) { error = e.message; }
  }

  async function handleDeletePort(id: string) {
    try {
      await deleteSdnPort(id);
      await load();
    } catch (e: any) { error = e.message; }
  }

  const tabs = [
    { id: 'summary', label: 'Overview' },
    { id: 'networks', label: 'Networks' },
    { id: 'security', label: 'Security Groups' },
    { id: 'ports', label: 'Ports' },
    { id: 'topology', label: 'Topology' },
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

  {#if tab === 'summary'}
    {#if status}
      <div class="grid grid-cols-2 lg:grid-cols-4 gap-3 mb-4">
        <div class="bg-pve-bg-card rounded p-3 border border-pve-border">
          <div class="text-2xs text-pve-text-muted uppercase tracking-wide mb-1">Networks</div>
          <div class="text-lg font-bold text-white">{status.networks_active}/{status.networks_total}</div>
          <div class="text-2xs text-pve-text-muted">active networks</div>
        </div>
        <div class="bg-pve-bg-card rounded p-3 border border-pve-border">
          <div class="text-2xs text-pve-text-muted uppercase tracking-wide mb-1">Ports</div>
          <div class="text-lg font-bold text-white">{status.ports_total}</div>
          <div class="text-2xs text-pve-text-muted">VM connections</div>
        </div>
        <div class="bg-pve-bg-card rounded p-3 border border-pve-border">
          <div class="text-2xs text-pve-text-muted uppercase tracking-wide mb-1">Security Groups</div>
          <div class="text-lg font-bold text-white">{status.security_groups_total}</div>
          <div class="text-2xs text-pve-text-muted">firewall policies</div>
        </div>
        <div class="bg-pve-bg-card rounded p-3 border border-pve-border">
          <div class="text-2xs text-pve-text-muted uppercase tracking-wide mb-1">Tunnels</div>
          <div class="text-lg font-bold text-green-400">{status.tunnels_up}</div>
          <div class="text-2xs text-pve-text-muted">VXLAN tunnels up</div>
        </div>
      </div>

      <!-- Architecture overview -->
      <div class="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <!-- SDN Features -->
        <div class="bg-pve-bg-card rounded p-4 border border-pve-border">
          <h3 class="text-xs font-semibold text-white mb-3">QuantaNet Features</h3>
          <div class="grid grid-cols-1 gap-y-2 text-xs">
            <div class="flex justify-between"><span class="text-pve-text-muted">Overlay Protocol</span><span class="text-white">VXLAN / Geneve</span></div>
            <div class="flex justify-between"><span class="text-pve-text-muted">Default MTU</span><span class="text-white">1450</span></div>
            <div class="flex justify-between"><span class="text-pve-text-muted">Encryption</span><span class="text-green-400">PQC (ML-KEM-768)</span></div>
            <div class="flex justify-between"><span class="text-pve-text-muted">Firewall</span><span class="text-white">Stateful (per-SG)</span></div>
            <div class="flex justify-between"><span class="text-pve-text-muted">VXLAN Port</span><span class="text-white">4789</span></div>
            <div class="flex justify-between"><span class="text-pve-text-muted">Max VNI</span><span class="text-white">16,777,215</span></div>
            <div class="flex justify-between"><span class="text-pve-text-muted">QoS</span><span class="text-white">Token Bucket</span></div>
            <div class="flex justify-between"><span class="text-pve-text-muted">Tunnel Mesh</span><span class="text-green-400">PQC Key Rotation</span></div>
          </div>
        </div>

        <!-- Network Flow -->
        <div class="bg-pve-bg-card rounded p-4 border border-pve-border">
          <h3 class="text-xs font-semibold text-white mb-3">Network Architecture</h3>
          <div class="space-y-2 text-2xs font-mono text-pve-text-secondary">
            <div class="bg-gray-800 rounded p-2 border border-pve-border text-center">
              <span class="text-quantum-400">VM</span> &rarr; VirtIO-net
            </div>
            <div class="text-center text-pve-text-muted">&darr;</div>
            <div class="bg-gray-800 rounded p-2 border border-pve-border text-center">
              <span class="text-yellow-400">Virtual Switch</span> (Flow Table)
            </div>
            <div class="text-center text-pve-text-muted">&darr;</div>
            <div class="bg-gray-800 rounded p-2 border border-pve-border text-center">
              <span class="text-red-400">Firewall</span> &rarr; <span class="text-blue-400">QoS</span>
            </div>
            <div class="text-center text-pve-text-muted">&darr;</div>
            <div class="bg-gray-800 rounded p-2 border border-pve-border text-center">
              VXLAN Encap &rarr; <span class="text-green-400">PQC Tunnel</span>
            </div>
          </div>
        </div>
      </div>
    {:else if !error}
      <div class="text-pve-text-muted text-xs">Loading SDN status...</div>
    {/if}

  {:else if tab === 'networks'}
    <div class="flex items-center justify-between mb-3">
      <h3 class="text-xs font-semibold text-white">Virtual Networks</h3>
      <button class="pve-btn bg-quantum-700 hover:bg-quantum-600 text-white" on:click={() => showCreateNet = !showCreateNet}>
        + Create Network
      </button>
    </div>

    {#if showCreateNet}
      <div class="bg-gray-800 rounded p-3 mb-3 border border-pve-border">
        <div class="grid grid-cols-2 lg:grid-cols-4 gap-2 mb-2">
          <div>
            <label class="text-2xs text-pve-text-muted block mb-0.5">Name</label>
            <input type="text" bind:value={newNetName} placeholder="prod-web"
              class="w-full bg-gray-700 border border-pve-border text-pve-text-primary rounded px-2 py-1 text-xs" />
          </div>
          <div>
            <label class="text-2xs text-pve-text-muted block mb-0.5">VNI</label>
            <input type="number" bind:value={newNetVni} min="1" max="16777215"
              class="w-full bg-gray-700 border border-pve-border text-pve-text-primary rounded px-2 py-1 text-xs" />
          </div>
          <div>
            <label class="text-2xs text-pve-text-muted block mb-0.5">Subnet</label>
            <input type="text" bind:value={newNetSubnet} placeholder="10.0.0.0/24"
              class="w-full bg-gray-700 border border-pve-border text-pve-text-primary rounded px-2 py-1 text-xs" />
          </div>
          <div>
            <label class="text-2xs text-pve-text-muted block mb-0.5">Gateway</label>
            <input type="text" bind:value={newNetGateway} placeholder="10.0.0.1"
              class="w-full bg-gray-700 border border-pve-border text-pve-text-primary rounded px-2 py-1 text-xs" />
          </div>
        </div>
        <div class="flex items-center gap-2">
          <button class="pve-btn bg-green-700 hover:bg-green-600 text-white"
            disabled={!newNetName.trim() || !newNetSubnet.trim()} on:click={handleCreateNetwork}>Create</button>
          <button class="pve-btn bg-gray-700 hover:bg-gray-600 text-pve-text-primary border border-pve-border"
            on:click={() => showCreateNet = false}>Cancel</button>
        </div>
      </div>
    {/if}

    <div class="bg-pve-bg-card rounded border border-pve-border overflow-hidden">
      <table class="w-full">
        <thead>
          <tr class="text-left text-2xs text-pve-text-muted border-b border-pve-border bg-pve-bg-card">
            <th class="px-3 py-2 font-medium">Name</th>
            <th class="px-3 py-2 font-medium">VNI</th>
            <th class="px-3 py-2 font-medium">Subnet</th>
            <th class="px-3 py-2 font-medium">Gateway</th>
            <th class="px-3 py-2 font-medium">Ports</th>
            <th class="px-3 py-2 font-medium">MTU</th>
            <th class="px-3 py-2 font-medium">PQC</th>
            <th class="px-3 py-2 font-medium">State</th>
            <th class="px-3 py-2 font-medium text-right">Actions</th>
          </tr>
        </thead>
        <tbody>
          {#each networks as net}
            <tr class="border-b border-pve-border/50 hover:bg-pve-bg-card-hover text-xs">
              <td class="px-3 py-2 text-white font-medium">{net.name}</td>
              <td class="px-3 py-2 text-pve-text-secondary font-mono">{net.vni}</td>
              <td class="px-3 py-2 text-pve-text-secondary font-mono">{net.subnet}</td>
              <td class="px-3 py-2 text-pve-text-secondary font-mono">{net.gateway || '-'}</td>
              <td class="px-3 py-2 text-pve-text-secondary">{(portsByNetwork[net.id] || []).length}</td>
              <td class="px-3 py-2 text-pve-text-muted">{net.mtu}</td>
              <td class="px-3 py-2">
                <span class="text-2xs {net.pqc_encrypted ? 'text-green-400' : 'text-gray-500'}">{net.pqc_encrypted ? 'Yes' : 'No'}</span>
              </td>
              <td class="px-3 py-2">
                <span class="px-1.5 py-0.5 rounded text-2xs {net.state === 'active' ? 'bg-green-900 text-green-300' : 'bg-yellow-900 text-yellow-300'}">{net.state}</span>
              </td>
              <td class="px-3 py-2 text-right">
                <button class="text-2xs text-red-400 hover:text-red-300" on:click={() => handleDeleteNetwork(net.id, net.name)}>Delete</button>
              </td>
            </tr>
          {:else}
            <tr><td colspan="9" class="px-3 py-6 text-center text-pve-text-muted text-xs">No virtual networks</td></tr>
          {/each}
        </tbody>
      </table>
    </div>

  {:else if tab === 'security'}
    <div class="flex items-center justify-between mb-3">
      <h3 class="text-xs font-semibold text-white">Security Groups</h3>
      <button class="pve-btn bg-quantum-700 hover:bg-quantum-600 text-white" on:click={() => showCreateSg = !showCreateSg}>
        + Create Security Group
      </button>
    </div>

    {#if showCreateSg}
      <div class="bg-gray-800 rounded p-3 mb-3 border border-pve-border">
        <div class="grid grid-cols-1 lg:grid-cols-3 gap-2 mb-2">
          <div>
            <label class="text-2xs text-pve-text-muted block mb-0.5">Name</label>
            <input type="text" bind:value={newSgName} placeholder="web-servers"
              class="w-full bg-gray-700 border border-pve-border text-pve-text-primary rounded px-2 py-1 text-xs" />
          </div>
          <div>
            <label class="text-2xs text-pve-text-muted block mb-0.5">Network</label>
            <select bind:value={newSgNetworkId}
              class="w-full bg-gray-700 border border-pve-border text-pve-text-primary rounded px-2 py-1 text-xs">
              <option value="">Select network...</option>
              {#each networks as n}
                <option value={n.id}>{n.name} (VNI {n.vni})</option>
              {/each}
            </select>
          </div>
          <div>
            <label class="text-2xs text-pve-text-muted block mb-0.5">Description</label>
            <input type="text" bind:value={newSgDescription} placeholder="Web server security group"
              class="w-full bg-gray-700 border border-pve-border text-pve-text-primary rounded px-2 py-1 text-xs" />
          </div>
        </div>
        <div class="flex items-center gap-2">
          <button class="pve-btn bg-green-700 hover:bg-green-600 text-white"
            disabled={!newSgName.trim() || !newSgNetworkId} on:click={handleCreateSg}>Create</button>
          <button class="pve-btn bg-gray-700 hover:bg-gray-600 text-pve-text-primary border border-pve-border"
            on:click={() => showCreateSg = false}>Cancel</button>
        </div>
      </div>
    {/if}

    <div class="bg-pve-bg-card rounded border border-pve-border overflow-hidden mb-3">
      <table class="w-full">
        <thead>
          <tr class="text-left text-2xs text-pve-text-muted border-b border-pve-border bg-pve-bg-card">
            <th class="px-3 py-2 font-medium">Name</th>
            <th class="px-3 py-2 font-medium">Network</th>
            <th class="px-3 py-2 font-medium">Description</th>
            <th class="px-3 py-2 font-medium text-right">Actions</th>
          </tr>
        </thead>
        <tbody>
          {#each securityGroups as sg}
            {@const sgNetName = networks.find(n => n.id === sg.network_id)?.name || sg.network_id.slice(0, 8)}
            <tr class="border-b border-pve-border/50 hover:bg-pve-bg-card-hover text-xs">
              <td class="px-3 py-2 text-white font-medium">{sg.name}</td>
              <td class="px-3 py-2 text-pve-text-secondary">{sgNetName}</td>
              <td class="px-3 py-2 text-pve-text-muted">{sg.description || '-'}</td>
              <td class="px-3 py-2 text-right whitespace-nowrap">
                <button class="text-2xs text-blue-400 hover:text-blue-300 mr-2" on:click={() => viewFwRules(sg.id, sg.name)}>Rules</button>
                <button class="text-2xs text-red-400 hover:text-red-300" on:click={() => handleDeleteSg(sg.id, sg.name)}>Delete</button>
              </td>
            </tr>
          {:else}
            <tr><td colspan="4" class="px-3 py-6 text-center text-pve-text-muted text-xs">No security groups</td></tr>
          {/each}
        </tbody>
      </table>
    </div>

    <!-- Firewall rules panel -->
    {#if showRules}
      <div class="bg-gray-800 rounded p-4 border border-pve-border">
        <div class="flex items-center justify-between mb-3">
          <h4 class="text-xs font-semibold text-white">Firewall Rules — {selectedSgName}</h4>
          <div class="flex items-center gap-2">
            <button class="pve-btn bg-quantum-700 hover:bg-quantum-600 text-white text-2xs" on:click={() => showAddRule = !showAddRule}>+ Add Rule</button>
            <button class="text-2xs text-pve-text-muted hover:text-white" on:click={() => { showRules = false; showAddRule = false; }}>Close</button>
          </div>
        </div>

        {#if showAddRule}
          <div class="bg-pve-bg-card rounded p-3 mb-3 border border-pve-border">
            <div class="grid grid-cols-2 lg:grid-cols-5 gap-2 mb-2">
              <div>
                <label class="text-2xs text-pve-text-muted block mb-0.5">Direction</label>
                <select bind:value={ruleDirection} class="w-full bg-gray-700 border border-pve-border text-pve-text-primary rounded px-2 py-1 text-xs">
                  <option value="ingress">Ingress</option>
                  <option value="egress">Egress</option>
                </select>
              </div>
              <div>
                <label class="text-2xs text-pve-text-muted block mb-0.5">Action</label>
                <select bind:value={ruleAction} class="w-full bg-gray-700 border border-pve-border text-pve-text-primary rounded px-2 py-1 text-xs">
                  <option value="allow">Allow</option>
                  <option value="deny">Deny</option>
                </select>
              </div>
              <div>
                <label class="text-2xs text-pve-text-muted block mb-0.5">Protocol</label>
                <select bind:value={ruleProtocol} class="w-full bg-gray-700 border border-pve-border text-pve-text-primary rounded px-2 py-1 text-xs">
                  <option value="tcp">TCP</option>
                  <option value="udp">UDP</option>
                  <option value="icmp">ICMP</option>
                  <option value="">Any</option>
                </select>
              </div>
              <div>
                <label class="text-2xs text-pve-text-muted block mb-0.5">Port Min</label>
                <input type="number" bind:value={rulePortMin} placeholder="e.g. 80" min="1" max="65535"
                  class="w-full bg-gray-700 border border-pve-border text-pve-text-primary rounded px-2 py-1 text-xs" />
              </div>
              <div>
                <label class="text-2xs text-pve-text-muted block mb-0.5">Port Max</label>
                <input type="number" bind:value={rulePortMax} placeholder="e.g. 443" min="1" max="65535"
                  class="w-full bg-gray-700 border border-pve-border text-pve-text-primary rounded px-2 py-1 text-xs" />
              </div>
            </div>
            <div class="flex items-center gap-2">
              <button class="pve-btn bg-green-700 hover:bg-green-600 text-white" on:click={handleAddRule}>Add</button>
              <button class="pve-btn bg-gray-700 hover:bg-gray-600 text-pve-text-primary border border-pve-border" on:click={() => showAddRule = false}>Cancel</button>
            </div>
          </div>
        {/if}

        <table class="w-full">
          <thead>
            <tr class="text-left text-2xs text-pve-text-muted border-b border-pve-border">
              <th class="px-2 py-1 font-medium">#</th>
              <th class="px-2 py-1 font-medium">Direction</th>
              <th class="px-2 py-1 font-medium">Action</th>
              <th class="px-2 py-1 font-medium">Protocol</th>
              <th class="px-2 py-1 font-medium">Ports</th>
              <th class="px-2 py-1 font-medium">Priority</th>
              <th class="px-2 py-1 font-medium text-right">Actions</th>
            </tr>
          </thead>
          <tbody>
            {#each fwRules as rule, i}
              <tr class="border-b border-pve-border/30 text-xs">
                <td class="px-2 py-1 text-pve-text-muted">{i + 1}</td>
                <td class="px-2 py-1">
                  <span class="px-1 py-0.5 rounded text-2xs {rule.direction === 'ingress' ? 'bg-blue-900 text-blue-300' : 'bg-purple-900 text-purple-300'}">{rule.direction}</span>
                </td>
                <td class="px-2 py-1">
                  <span class="text-2xs {rule.action === 'allow' ? 'text-green-400' : 'text-red-400'}">{rule.action}</span>
                </td>
                <td class="px-2 py-1 text-pve-text-secondary">{rule.protocol || 'any'}</td>
                <td class="px-2 py-1 text-pve-text-secondary font-mono">
                  {#if rule.port_min && rule.port_max && rule.port_min !== rule.port_max}
                    {rule.port_min}-{rule.port_max}
                  {:else if rule.port_min}
                    {rule.port_min}
                  {:else}
                    *
                  {/if}
                </td>
                <td class="px-2 py-1 text-pve-text-muted">{rule.priority}</td>
                <td class="px-2 py-1 text-right">
                  <button class="text-2xs text-red-400 hover:text-red-300" on:click={() => handleDeleteRule(rule.id)}>Delete</button>
                </td>
              </tr>
            {:else}
              <tr><td colspan="7" class="px-2 py-4 text-center text-pve-text-muted text-xs">No rules — default deny all</td></tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/if}

  {:else if tab === 'ports'}
    <div class="flex items-center justify-between mb-3">
      <h3 class="text-xs font-semibold text-white">Virtual Ports</h3>
      <button class="pve-btn bg-quantum-700 hover:bg-quantum-600 text-white" on:click={() => showCreatePort = !showCreatePort}>
        + Create Port
      </button>
    </div>

    {#if showCreatePort}
      <div class="bg-gray-800 rounded p-3 mb-3 border border-pve-border">
        <div class="grid grid-cols-2 lg:grid-cols-5 gap-2 mb-2">
          <div>
            <label class="text-2xs text-pve-text-muted block mb-0.5">Network</label>
            <select bind:value={portNetworkId}
              class="w-full bg-gray-700 border border-pve-border text-pve-text-primary rounded px-2 py-1 text-xs">
              <option value="">Select...</option>
              {#each networks as n}
                <option value={n.id}>{n.name}</option>
              {/each}
            </select>
          </div>
          <div>
            <label class="text-2xs text-pve-text-muted block mb-0.5">VM ID</label>
            <input type="text" bind:value={portVmId} placeholder="vm-uuid"
              class="w-full bg-gray-700 border border-pve-border text-pve-text-primary rounded px-2 py-1 text-xs" />
          </div>
          <div>
            <label class="text-2xs text-pve-text-muted block mb-0.5">MAC</label>
            <input type="text" bind:value={portMac} placeholder="52:54:00:xx:xx:xx"
              class="w-full bg-gray-700 border border-pve-border text-pve-text-primary rounded px-2 py-1 text-xs" />
          </div>
          <div>
            <label class="text-2xs text-pve-text-muted block mb-0.5">Host ID</label>
            <input type="text" bind:value={portHostId} placeholder="host-uuid"
              class="w-full bg-gray-700 border border-pve-border text-pve-text-primary rounded px-2 py-1 text-xs" />
          </div>
          <div>
            <label class="text-2xs text-pve-text-muted block mb-0.5">IP (optional)</label>
            <input type="text" bind:value={portIp} placeholder="10.0.0.10"
              class="w-full bg-gray-700 border border-pve-border text-pve-text-primary rounded px-2 py-1 text-xs" />
          </div>
        </div>
        <div class="flex items-center gap-2">
          <button class="pve-btn bg-green-700 hover:bg-green-600 text-white"
            disabled={!portNetworkId || !portVmId.trim() || !portMac.trim() || !portHostId.trim()} on:click={handleCreatePort}>Create</button>
          <button class="pve-btn bg-gray-700 hover:bg-gray-600 text-pve-text-primary border border-pve-border"
            on:click={() => showCreatePort = false}>Cancel</button>
        </div>
      </div>
    {/if}

    <div class="bg-pve-bg-card rounded border border-pve-border overflow-hidden">
      <table class="w-full">
        <thead>
          <tr class="text-left text-2xs text-pve-text-muted border-b border-pve-border bg-pve-bg-card">
            <th class="px-3 py-2 font-medium">Network</th>
            <th class="px-3 py-2 font-medium">VM</th>
            <th class="px-3 py-2 font-medium">MAC</th>
            <th class="px-3 py-2 font-medium">IP</th>
            <th class="px-3 py-2 font-medium">Host</th>
            <th class="px-3 py-2 font-medium">State</th>
            <th class="px-3 py-2 font-medium text-right">Actions</th>
          </tr>
        </thead>
        <tbody>
          {#each ports as port}
            <tr class="border-b border-pve-border/50 hover:bg-pve-bg-card-hover text-xs">
              <td class="px-3 py-2 text-white">{netName(port.network_id)}</td>
              <td class="px-3 py-2 text-pve-text-secondary font-mono text-2xs">{port.vm_id.slice(0, 8)}</td>
              <td class="px-3 py-2 text-pve-text-secondary font-mono">{port.mac}</td>
              <td class="px-3 py-2 text-pve-text-secondary font-mono">{port.ip || '-'}</td>
              <td class="px-3 py-2 text-pve-text-muted font-mono text-2xs">{port.host_id.slice(0, 8)}</td>
              <td class="px-3 py-2">
                <span class="px-1.5 py-0.5 rounded text-2xs {port.state === 'active' ? 'bg-green-900 text-green-300' : 'bg-gray-700 text-gray-300'}">{port.state}</span>
              </td>
              <td class="px-3 py-2 text-right">
                <button class="text-2xs text-red-400 hover:text-red-300" on:click={() => handleDeletePort(port.id)}>Delete</button>
              </td>
            </tr>
          {:else}
            <tr><td colspan="7" class="px-3 py-6 text-center text-pve-text-muted text-xs">No virtual ports</td></tr>
          {/each}
        </tbody>
      </table>
    </div>

  {:else if tab === 'topology'}
    <div class="bg-pve-bg-card rounded p-4 border border-pve-border">
      <h3 class="text-xs font-semibold text-white mb-3">Network Topology</h3>
      <p class="text-2xs text-pve-text-muted mb-4">
        VXLAN/Geneve overlay mesh with PQC-encrypted tunnels between hosts.
      </p>
      {#if networks.length > 0}
        <div class="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
          {#each networks as net}
            {@const netPorts = portsByNetwork[net.id] || []}
            {@const netSgs = securityGroups.filter(sg => sg.network_id === net.id)}
            <div class="bg-gray-800 rounded p-3 border border-pve-border">
              <div class="flex items-center justify-between mb-2">
                <span class="text-xs text-white font-medium">{net.name}</span>
                <span class="text-2xs text-pve-text-muted">VNI {net.vni}</span>
              </div>
              <div class="text-2xs text-pve-text-muted mb-1">{net.subnet} {net.gateway ? `(gw ${net.gateway})` : ''}</div>
              <div class="flex items-center gap-2 mb-2 text-2xs">
                <span class="text-pve-text-muted">{netPorts.length} port{netPorts.length !== 1 ? 's' : ''}</span>
                <span class="text-pve-text-muted">{netSgs.length} SG{netSgs.length !== 1 ? 's' : ''}</span>
                {#if net.pqc_encrypted}<span class="text-green-400">PQC</span>{/if}
              </div>
              {#each netPorts.slice(0, 5) as port}
                <div class="flex items-center gap-1.5 text-2xs py-0.5">
                  <span class="status-dot {port.state === 'active' ? 'running' : 'stopped'}"></span>
                  <span class="text-pve-text-secondary font-mono">{port.mac}</span>
                  <span class="text-pve-text-muted">{port.ip || 'no IP'}</span>
                </div>
              {/each}
              {#if netPorts.length > 5}
                <div class="text-2xs text-pve-text-muted mt-1">+{netPorts.length - 5} more</div>
              {/if}
            </div>
          {/each}
        </div>
      {:else}
        <p class="text-pve-text-muted text-xs text-center">No networks configured</p>
      {/if}
    </div>
  {/if}
</div>
