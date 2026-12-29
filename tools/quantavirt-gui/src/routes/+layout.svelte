<script lang="ts">
  import '../app.css';
  import { onMount } from 'svelte';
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
  import VncConsole from '$lib/components/VncConsole.svelte';
  import { selection, activeTab } from '$lib/stores/navigation';
  import type { TreeSelection } from '$lib/stores/navigation';
  import { auth, isAuthenticated, login, loginNotice, logout, restoreSession } from '$lib/stores/auth';
  import type { LoginResult } from '$lib/stores/auth';
  import { getBaseUrl, isTauri, restoreBaseUrl, setBaseUrl, trustCertificate } from '$lib/api/client';

  // --- Login form state ---
  let loginUsername = '';
  let loginPassword = '';
  let loginError = '';
  let loginLoading = false;
  // Desktop app only: the server's address, and its certificate if the user
  // has to decide whether to trust it. In a browser both are the browser's.
  let desktop = false;
  let loginServer = '';
  let untrusted: LoginResult['certificate'];
  let initialized = false;

  // --- Console state ---
  let showConsole = false;
  let consoleVmId = '';
  // Not to be open again after the next login.
  $: if (!authenticated) showConsole = false;

  // --- Initialize: restore saved session and base URL ---
  onMount(() => {
    desktop = isTauri();
    restoreBaseUrl();
    restoreSession();
    initialized = true;
  });

  // The address may have been changed in Settings, which also logs out.
  $: if (initialized && !$isAuthenticated) loginServer = getBaseUrl();

  async function handleLogin() {
    if (loginLoading || !loginUsername || !loginPassword) return;
    loginError = '';
    untrusted = undefined;
    loginLoading = true;
    if (desktop) {
      setBaseUrl(loginServer);
      loginServer = getBaseUrl();
    }
    const result = await login(loginUsername, loginPassword);
    loginLoading = false;
    if (!result.success) {
      loginNotice.set('');
      loginError = result.error || 'Login failed';
      untrusted = result.certificate;
    } else {
      loginUsername = '';
      loginPassword = '';
    }
  }

  function handleTrust() {
    if (!untrusted) return;
    trustCertificate(getBaseUrl(), untrusted.fingerprint);
    handleLogin();
  }

  function handleLogout() {
    logout();
  }

  function handleLoginKeydown(e: KeyboardEvent) {
    if (e.key === 'Enter') handleLogin();
  }

  // --- Main app state ---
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
        if ($selection.id) {
          import('$lib/api/client').then(m => m.startVm($selection.id!).then(() => vmPanel?.refresh()));
        }
        break;
      case 'stop-vm':
        if ($selection.id) {
          import('$lib/api/client').then(m => m.stopVm($selection.id!).then(() => vmPanel?.refresh()));
        }
        break;
      case 'delete-vm':
        if ($selection.id && confirm('Delete this VM? This cannot be undone.')) {
          import('$lib/api/client').then(m => m.deleteVm($selection.id!).then(() => {
            import('$lib/stores/navigation').then(n => n.selectNode('datacenter', null, 'Datacenter'));
          }));
        }
        break;
      case 'console-vm':
        if ($selection.id) {
          showConsole = true;
          consoleVmId = $selection.id;
        }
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
  $: authenticated = $isAuthenticated;
  $: currentUser = $auth.username;
</script>

{#if !initialized}
  <!-- Loading state while restoring session -->
  <div class="flex h-screen items-center justify-center bg-pve-bg">
    <div class="text-pve-text-muted text-sm">Loading...</div>
  </div>
{:else if !authenticated}
  <!-- Login Screen; scrolls if the window is too low for it -->
  <div class="flex h-screen overflow-y-auto bg-pve-bg">
    <div class="w-full max-w-sm m-auto py-4">
      <!-- Logo -->
      <div class="text-center mb-6">
        <div class="inline-flex items-center justify-center w-14 h-14 rounded-xl bg-quantum-600 mb-3">
          <span class="text-white text-2xl font-bold">Q</span>
        </div>
        <h1 class="text-xl font-bold text-white">QuantaVirt</h1>
        <p class="text-pve-text-muted text-xs mt-1">Post-Quantum Secure Virtualization</p>
      </div>

      <!-- Login Card -->
      <div class="bg-pve-bg-card border border-pve-border rounded-lg shadow-2xl">
        <div class="px-5 py-4 border-b border-pve-border">
          <h2 class="text-sm font-semibold text-white">Sign in to QuantaCenter</h2>
        </div>
        <div class="p-5 space-y-4">
          {#if $loginNotice}
            <div class="bg-gray-800 border border-pve-border rounded p-2.5 text-pve-text-secondary text-xs">
              {$loginNotice}
            </div>
          {/if}
          {#if loginError}
            <div class="bg-red-900/40 border border-red-800 rounded p-2.5 text-red-300 text-xs space-y-2" role="alert">
              <p>{loginError}</p>
              {#if untrusted}
                {#if untrusted.changed}
                  <p>
                    Either QuantaCenter's certificate was replaced, or someone is
                    impersonating it. Ask its administrator before you continue.
                  </p>
                {/if}
                <p>Its SHA-256 fingerprint is</p>
                <p id="login-fingerprint" class="font-mono break-all text-white">{untrusted.fingerprint}</p>
                <p>
                  Compare it with the "TLS certificate SHA-256 fingerprint" in
                  QuantaCenter's startup log. Your password has not been sent.
                </p>
                <button
                  id="login-trust"
                  on:click={handleTrust}
                  class="w-full py-2 bg-gray-700 hover:bg-gray-600 text-white rounded text-xs font-medium transition-colors"
                >
                  It matches: trust this certificate and sign in
                </button>
              {/if}
            </div>
          {/if}

          {#if desktop}
            <div>
              <label for="login-server" class="block text-2xs text-pve-text-muted mb-1">Server</label>
              <input
                id="login-server"
                bind:value={loginServer}
                on:input={() => { untrusted = undefined; loginError = ''; }}
                on:keydown={handleLoginKeydown}
                placeholder="https://quantacenter.example:8443"
                autocomplete="off"
                spellcheck="false"
                class="w-full bg-gray-800 border border-pve-border text-pve-text-primary rounded px-3 py-2 text-sm
                       focus:outline-none focus:ring-1 focus:ring-quantum-500 focus:border-quantum-500
                       placeholder-pve-text-muted"
              />
            </div>
          {/if}

          <div>
            <label for="login-user" class="block text-2xs text-pve-text-muted mb-1">Username</label>
            <input
              id="login-user"
              bind:value={loginUsername}
              on:keydown={handleLoginKeydown}
              placeholder="admin"
              autocomplete="username"
              class="w-full bg-gray-800 border border-pve-border text-pve-text-primary rounded px-3 py-2 text-sm
                     focus:outline-none focus:ring-1 focus:ring-quantum-500 focus:border-quantum-500
                     placeholder-pve-text-muted"
            />
          </div>
          <div>
            <label for="login-pass" class="block text-2xs text-pve-text-muted mb-1">Password</label>
            <input
              id="login-pass"
              bind:value={loginPassword}
              on:keydown={handleLoginKeydown}
              type="password"
              placeholder="Password"
              autocomplete="current-password"
              class="w-full bg-gray-800 border border-pve-border text-pve-text-primary rounded px-3 py-2 text-sm
                     focus:outline-none focus:ring-1 focus:ring-quantum-500 focus:border-quantum-500
                     placeholder-pve-text-muted"
            />
          </div>
          <button
            id="login-submit"
            on:click={handleLogin}
            disabled={loginLoading || !loginUsername || !loginPassword}
            class="w-full py-2.5 bg-quantum-600 hover:bg-quantum-500 disabled:opacity-50 disabled:cursor-not-allowed
                   text-white rounded text-sm font-medium transition-colors"
          >
            {loginLoading ? 'Signing in...' : 'Sign In'}
          </button>
        </div>
        <div class="px-5 py-3 border-t border-pve-border text-center">
          <p class="text-2xs text-pve-text-muted">
            {#if desktop && loginServer.trim().startsWith('http://')}
              Unencrypted connection to this computer
            {:else}
              PQC-TLS 1.3 (ML-KEM-768) encrypted connection
            {/if}
          </p>
        </div>
      </div>
    </div>
  </div>
{:else}
  <!-- Authenticated: Main Application -->
  <div class="flex h-screen bg-pve-bg text-pve-text-primary overflow-hidden">
    <!-- Left: Tree Sidebar -->
    <TreeSidebar />

    <!-- Right: Toolbar + Content -->
    <div class="flex-1 flex flex-col overflow-hidden">
      <Toolbar on:action={handleToolbarAction}>
        <svelte:fragment slot="user">
          <div class="flex items-center gap-2 text-xs text-pve-text-secondary">
            <span>{currentUser || 'user'}</span>
            <button
              on:click={handleLogout}
              class="px-2 py-1 text-2xs text-pve-text-muted hover:text-red-400 hover:bg-red-900/30 rounded transition-colors"
            >
              Logout
            </button>
          </div>
        </svelte:fragment>
      </Toolbar>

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
  {#if showConsole}
    <VncConsole vmId={consoleVmId} onClose={() => { showConsole = false; consoleVmId = ''; }} />
  {/if}

  <!-- SvelteKit slot for child routes (hidden; app uses panel-based navigation) -->
  <div class="hidden"><slot /></div>
{/if}
