<script lang="ts">
  import { createVm, listHosts, listImages, listStoragePools } from '$lib/api/client';
  import type { HostInfo, ImageInfo, StoragePoolInfo, PortForwardRequest } from '$lib/api/client';
  import { onMount, createEventDispatcher } from 'svelte';

  const dispatch = createEventDispatcher();

  export let visible = false;

  let hosts: HostInfo[] = [];
  let storagePools: StoragePoolInfo[] = [];
  let name = '';
  let vcpus = 2;
  let memoryMb = 2048;
  let pqcEnabled = false;
  const OTHER_ISO = 'other';
  let isos: ImageInfo[] = [];
  let isoChoice = ''; // path of an uploaded ISO, or OTHER_ISO
  let isoPath = '';
  let diskSizeGb = 20;
  let bootOrder = 'cdrom';
  let gpuDevice = '';
  let cloudInitHostname = '';
  let cloudInitSshKey = '';
  let selectedPool = 'local-default';
  let portForwards: PortForwardRequest[] = [{ protocol: 'tcp', host_port: 2222, guest_port: 22 }];
  let tpmMode = 'none';
  let tpmDevice = '';
  let error = '';

  function addPortForward() {
    portForwards = [...portForwards, { protocol: 'tcp', host_port: 0, guest_port: 0 }];
  }

  function removePortForward(index: number) {
    portForwards = portForwards.filter((_, i) => i !== index);
  }

  onMount(async () => {
    try {
      hosts = await listHosts();
    } catch {}
    try {
      storagePools = await listStoragePools();
    } catch {}
  });

  // Each time the dialog opens: one may have been uploaded since.
  $: if (visible) loadIsos();

  async function loadIsos() {
    try {
      isos = (await listImages('iso')).filter((i) => i.file_path);
    } catch {}
  }

  async function handleCreate() {
    error = '';
    if (!name.trim()) {
      error = 'Name is required';
      return;
    }
    if (tpmMode === 'passthrough' && !tpmDevice.trim()) {
      error = 'TPM passthrough needs a host device (e.g. /dev/tpm0)';
      return;
    }
    try {
      const sshKeys = cloudInitSshKey.trim() ? cloudInitSshKey.trim().split('\n').filter(k => k.trim()) : undefined;
      const validPorts = portForwards.filter(pf => pf.host_port > 0 && pf.guest_port > 0);
      const tpm = tpmMode === 'none' ? undefined : tpmMode;
      const tpmDev = tpmMode === 'passthrough' ? (tpmDevice.trim() || undefined) : undefined;
      const iso = isoChoice === OTHER_ISO ? isoPath.trim() : isoChoice;
      await createVm(name.trim(), vcpus, memoryMb, pqcEnabled, undefined, iso || undefined, diskSizeGb, bootOrder, gpuDevice.trim() || undefined, cloudInitHostname.trim() || undefined, sshKeys, validPorts.length > 0 ? validPorts : undefined, tpm, tpmDev);
      name = '';
      vcpus = 2;
      memoryMb = 2048;
      pqcEnabled = false;
      isoChoice = '';
      isoPath = '';
      diskSizeGb = 20;
      bootOrder = 'cdrom';
      gpuDevice = '';
      cloudInitHostname = '';
      cloudInitSshKey = '';
      selectedPool = 'local-default';
      portForwards = [{ protocol: 'tcp', host_port: 2222, guest_port: 22 }];
      tpmMode = 'none';
      tpmDevice = '';
      visible = false;
      dispatch('created');
    } catch (e: any) {
      error = e.message;
    }
  }

  function close() {
    visible = false;
    error = '';
  }
</script>

{#if visible}
  <!-- Backdrop -->
  <div class="fixed inset-0 bg-black/60 z-40" on:click={close} on:keydown={(e) => e.key === 'Escape' && close()} role="presentation"></div>

  <!-- Dialog -->
  <div class="fixed top-1/2 left-1/2 -translate-x-1/2 -translate-y-1/2 z-50 bg-pve-bg-card border border-pve-border rounded-lg shadow-2xl w-[400px]">
    <div class="px-4 py-3 border-b border-pve-border flex items-center justify-between">
      <h2 class="text-sm font-semibold text-white">Create Virtual Machine</h2>
      <button class="text-pve-text-muted hover:text-white text-lg leading-none" on:click={close}>&times;</button>
    </div>

    <div class="p-4 space-y-3">
      {#if error}
        <div class="bg-red-900/40 border border-red-800 rounded p-2 text-red-300 text-2xs">{error}</div>
      {/if}

      <div>
        <label class="block text-2xs text-pve-text-muted mb-0.5">VM Name</label>
        <input bind:value={name} placeholder="my-vm" class="bg-gray-800 border border-pve-border text-pve-text-primary rounded px-2 py-1.5 text-xs w-full focus:outline-none focus:ring-1 focus:ring-quantum-500" />
      </div>

      <div class="grid grid-cols-2 gap-3">
        <div>
          <label class="block text-2xs text-pve-text-muted mb-0.5">vCPUs</label>
          <input bind:value={vcpus} type="number" min="1" max="64" class="bg-gray-800 border border-pve-border text-pve-text-primary rounded px-2 py-1.5 text-xs w-full focus:outline-none focus:ring-1 focus:ring-quantum-500" />
        </div>
        <div>
          <label class="block text-2xs text-pve-text-muted mb-0.5">Memory (MB)</label>
          <input bind:value={memoryMb} type="number" min="256" step="256" class="bg-gray-800 border border-pve-border text-pve-text-primary rounded px-2 py-1.5 text-xs w-full focus:outline-none focus:ring-1 focus:ring-quantum-500" />
        </div>
      </div>

      <div>
        <label class="block text-2xs text-pve-text-muted mb-0.5">ISO Image</label>
        <select id="vm-iso" bind:value={isoChoice} class="bg-gray-800 border border-pve-border text-pve-text-primary rounded px-2 py-1.5 text-xs w-full focus:outline-none focus:ring-1 focus:ring-quantum-500">
          <option value="">None</option>
          {#each isos as iso}
            <option value={iso.file_path}>{iso.name}</option>
          {/each}
          <option value={OTHER_ISO}>Other file on the host...</option>
        </select>
        {#if isoChoice === OTHER_ISO}
          <input bind:value={isoPath} placeholder="/path/to/alpine.iso" class="mt-1 bg-gray-800 border border-pve-border text-pve-text-primary rounded px-2 py-1.5 text-xs w-full focus:outline-none focus:ring-1 focus:ring-quantum-500" />
        {/if}
      </div>

      <div class="grid grid-cols-2 gap-3">
        <div>
          <label class="block text-2xs text-pve-text-muted mb-0.5">Disk Size (GB)</label>
          <input bind:value={diskSizeGb} type="number" min="1" max="10000" class="bg-gray-800 border border-pve-border text-pve-text-primary rounded px-2 py-1.5 text-xs w-full focus:outline-none focus:ring-1 focus:ring-quantum-500" />
        </div>
        <div>
          <label class="block text-2xs text-pve-text-muted mb-0.5">Boot Order</label>
          <select bind:value={bootOrder} class="bg-gray-800 border border-pve-border text-pve-text-primary rounded px-2 py-1.5 text-xs w-full focus:outline-none focus:ring-1 focus:ring-quantum-500">
            <option value="cdrom">CD-ROM first</option>
            <option value="hdd">HDD first</option>
          </select>
        </div>
      </div>

      <div>
        <label class="block text-2xs text-pve-text-muted mb-0.5">Storage Pool</label>
        <select bind:value={selectedPool} class="bg-gray-800 border border-pve-border text-pve-text-primary rounded px-2 py-1.5 text-xs w-full focus:outline-none focus:ring-1 focus:ring-quantum-500">
          {#each storagePools as pool}
            <option value={pool.id}>{pool.name} ({pool.type})</option>
          {/each}
          {#if storagePools.length === 0}
            <option value="local-default">Local Storage</option>
          {/if}
        </select>
      </div>

      <div>
        <label class="block text-2xs text-pve-text-muted mb-0.5">GPU Device (PCI)</label>
        <input bind:value={gpuDevice} placeholder="0000:01:00.0" class="bg-gray-800 border border-pve-border text-pve-text-primary rounded px-2 py-1.5 text-xs w-full focus:outline-none focus:ring-1 focus:ring-quantum-500" />
      </div>

      <div class="grid grid-cols-2 gap-3">
        <div>
          <label class="block text-2xs text-pve-text-muted mb-0.5">TPM 2.0</label>
          <select bind:value={tpmMode} class="bg-gray-800 border border-pve-border text-pve-text-primary rounded px-2 py-1.5 text-xs w-full focus:outline-none focus:ring-1 focus:ring-quantum-500">
            <option value="none">None</option>
            <option value="simulator">Simulator (sealed to host key)</option>
            <option value="passthrough">Passthrough (host TPM)</option>
          </select>
        </div>
        <div>
          {#if tpmMode === 'passthrough'}
            <label class="block text-2xs text-pve-text-muted mb-0.5">TPM Device</label>
            <input bind:value={tpmDevice} placeholder="/dev/tpm0" class="bg-gray-800 border border-pve-border text-pve-text-primary rounded px-2 py-1.5 text-xs w-full focus:outline-none focus:ring-1 focus:ring-quantum-500" />
          {:else}
            &nbsp;
          {/if}
        </div>
      </div>

      <div class="grid grid-cols-2 gap-3">
        <div>
          <label class="block text-2xs text-pve-text-muted mb-0.5">Hostname</label>
          <input bind:value={cloudInitHostname} placeholder="my-vm" class="bg-gray-800 border border-pve-border text-pve-text-primary rounded px-2 py-1.5 text-xs w-full focus:outline-none focus:ring-1 focus:ring-quantum-500" />
        </div>
        <div>&nbsp;</div>
      </div>

      <div>
        <label class="block text-2xs text-pve-text-muted mb-0.5">SSH Public Key</label>
        <textarea bind:value={cloudInitSshKey} placeholder="ssh-ed25519 AAAA..." rows="2" class="bg-gray-800 border border-pve-border text-pve-text-primary rounded px-2 py-1.5 text-xs w-full focus:outline-none focus:ring-1 focus:ring-quantum-500 resize-y"></textarea>
      </div>

      <!-- Port Forwards -->
      <div>
        <div class="flex items-center justify-between mb-1">
          <label class="text-2xs text-pve-text-muted">Port Forwards</label>
          <button
            type="button"
            class="text-2xs px-1.5 py-0.5 rounded bg-quantum-800 text-quantum-300 hover:bg-quantum-700"
            on:click={addPortForward}
          >+ Add Rule</button>
        </div>
        {#each portForwards as pf, i}
          <div class="flex items-center gap-2 mb-1">
            <select bind:value={pf.protocol} class="bg-gray-800 border border-pve-border text-pve-text-primary rounded px-1.5 py-1 text-2xs w-16 focus:outline-none focus:ring-1 focus:ring-quantum-500">
              <option value="tcp">TCP</option>
              <option value="udp">UDP</option>
            </select>
            <input bind:value={pf.host_port} type="number" min="1" max="65535" placeholder="Host" class="bg-gray-800 border border-pve-border text-pve-text-primary rounded px-1.5 py-1 text-2xs w-20 focus:outline-none focus:ring-1 focus:ring-quantum-500" />
            <span class="text-pve-text-muted text-2xs">-&gt;</span>
            <input bind:value={pf.guest_port} type="number" min="1" max="65535" placeholder="Guest" class="bg-gray-800 border border-pve-border text-pve-text-primary rounded px-1.5 py-1 text-2xs w-20 focus:outline-none focus:ring-1 focus:ring-quantum-500" />
            <button
              type="button"
              class="text-red-400 hover:text-red-300 text-xs leading-none"
              on:click={() => removePortForward(i)}
            >&times;</button>
          </div>
        {/each}
        {#if portForwards.length === 0}
          <p class="text-2xs text-pve-text-muted">No port forwards (default: SSH 2222-&gt;22)</p>
        {/if}
      </div>

      <label class="flex items-center gap-2 text-xs text-pve-text-secondary cursor-pointer">
        <input type="checkbox" bind:checked={pqcEnabled} class="rounded border-pve-border" />
        Enable PQC (QUAC100 passthrough)
      </label>
    </div>

    <div class="px-4 py-3 border-t border-pve-border flex justify-end gap-2">
      <button class="pve-btn bg-gray-700 hover:bg-gray-600 text-pve-text-primary border border-pve-border" on:click={close}>Cancel</button>
      <button class="pve-btn bg-quantum-600 hover:bg-quantum-500 text-white" on:click={handleCreate}>Create</button>
    </div>
  </div>
{/if}
