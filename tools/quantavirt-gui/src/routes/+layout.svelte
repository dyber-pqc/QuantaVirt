<script lang="ts">
  import '../app.css';
  import TreeSidebar from '$lib/components/TreeSidebar.svelte';
  import Toolbar from '$lib/components/Toolbar.svelte';
  import CreateVmDialog from '$lib/components/CreateVmDialog.svelte';
  import RegisterHostDialog from '$lib/components/RegisterHostDialog.svelte';
  import DatacenterPanel from '$lib/panels/DatacenterPanel.svelte';
  import NodePanel from '$lib/panels/NodePanel.svelte';
  import VmPanel from '$lib/panels/VmPanel.svelte';
  import StoragePanel from '$lib/panels/StoragePanel.svelte';
  import NetworkPanel from '$lib/panels/NetworkPanel.svelte';
  import SettingsPanel from '$lib/panels/SettingsPanel.svelte';
  import HaPanel from '$lib/panels/HaPanel.svelte';
  import AlertsPanel from '$lib/panels/AlertsPanel.svelte';
  import DrsPanel from '$lib/panels/DrsPanel.svelte';
  import ImagesPanel from '$lib/panels/ImagesPanel.svelte';
  import DrPanel from '$lib/panels/DrPanel.svelte';
  import SanPanel from '$lib/panels/SanPanel.svelte';
  import SdnPanel from '$lib/panels/SdnPanel.svelte';
  import GuestPanel from '$lib/panels/GuestPanel.svelte';
  import { selection, activeTab } from '$lib/stores/navigation';
  import type { TreeSelection } from '$lib/stores/navigation';

  let showCreateVm = false;
  let showRegisterHost = false;

  // Panel refs for refresh
  let dcPanel: DatacenterPanel;
  let nodePanel: NodePanel;
  let vmPanel: VmPanel;
  let storagePanel: StoragePanel;
  let networkPanel: NetworkPanel;
  let haPanel: HaPanel;
  let alertsPanel: AlertsPanel;
  let drsPanel: DrsPanel;
  let imagesPanel: ImagesPanel;
  let drPanel: DrPanel;
  let sanPanel: SanPanel;
  let sdnPanel: SdnPanel;
  let guestPanel: GuestPanel;

  function handleToolbarAction(e: CustomEvent<{ action: string; selection: TreeSelection }>) {
    const { action } = e.detail;
    switch (action) {
      case 'create-vm':
        showCreateVm = true;
        break;
      case 'register-host':
        showRegisterHost = true;
        break;
      case 'start-vm':
      case 'stop-vm':
      case 'delete-vm':
        vmPanel?.refresh();
        break;
      case 'create-disk':
        storagePanel?.openCreate();
        break;
      case 'refresh':
        refreshCurrentPanel();
        break;
    }
  }

  function refreshCurrentPanel() {
    const sel = $selection;
    switch (sel.type) {
      case 'datacenter': dcPanel?.refresh(); break;
      case 'node': nodePanel?.refresh(); break;
      case 'vm': vmPanel?.refresh(); break;
      case 'storage': storagePanel?.refresh(); break;
      case 'network': networkPanel?.refresh(); break;
      case 'ha': haPanel?.refresh(); break;
      case 'alerts': alertsPanel?.refresh(); break;
      case 'drs': drsPanel?.refresh(); break;
      case 'images': imagesPanel?.refresh(); break;
      case 'dr': drPanel?.refresh(); break;
      case 'san': sanPanel?.refresh(); break;
      case 'sdn': sdnPanel?.refresh(); break;
      case 'guest': guestPanel?.refresh(); break;
    }
  }

  function handleCreated() {
    refreshCurrentPanel();
  }

  // When security is selected from tree, switch to datacenter with security tab
  $: if ($selection.type === 'security') {
    activeTab.set('security');
  }

  $: sel = $selection;
</script>

<div class="flex h-screen bg-pve-bg text-pve-text-primary overflow-hidden">
  <!-- Left: Tree Sidebar -->
  <TreeSidebar />

  <!-- Right: Toolbar + Content -->
  <div class="flex-1 flex flex-col overflow-hidden">
    <Toolbar on:action={handleToolbarAction} />

    <!-- Main content panel (changes based on tree selection) -->
    <div class="flex-1 flex flex-col overflow-hidden">
      {#if sel.type === 'datacenter' || sel.type === 'security'}
        <DatacenterPanel bind:this={dcPanel} />
      {:else if sel.type === 'node' && sel.id}
        <NodePanel bind:this={nodePanel} hostId={sel.id} />
      {:else if sel.type === 'vm' && sel.id}
        <VmPanel bind:this={vmPanel} vmId={sel.id} />
      {:else if sel.type === 'storage'}
        <StoragePanel bind:this={storagePanel} />
      {:else if sel.type === 'network'}
        <NetworkPanel bind:this={networkPanel} />
      {:else if sel.type === 'ha'}
        <HaPanel bind:this={haPanel} />
      {:else if sel.type === 'alerts'}
        <AlertsPanel bind:this={alertsPanel} />
      {:else if sel.type === 'drs'}
        <DrsPanel bind:this={drsPanel} />
      {:else if sel.type === 'images'}
        <ImagesPanel bind:this={imagesPanel} />
      {:else if sel.type === 'dr'}
        <DrPanel bind:this={drPanel} />
      {:else if sel.type === 'san'}
        <SanPanel bind:this={sanPanel} />
      {:else if sel.type === 'sdn'}
        <SdnPanel bind:this={sdnPanel} />
      {:else if sel.type === 'guest'}
        <GuestPanel bind:this={guestPanel} />
      {:else if sel.type === 'settings'}
        <SettingsPanel />
      {:else}
        <DatacenterPanel bind:this={dcPanel} />
      {/if}
    </div>
  </div>
</div>

<!-- Modal dialogs -->
<CreateVmDialog bind:visible={showCreateVm} on:created={handleCreated} />
<RegisterHostDialog bind:visible={showRegisterHost} on:registered={handleCreated} />
