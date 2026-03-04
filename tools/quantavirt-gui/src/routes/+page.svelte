<script lang="ts">
  import { onMount } from 'svelte';
  import { invoke } from '@tauri-apps/api/tauri';
  import VmList from $lib/components/VmList.svelte';
  import SystemStatus from $lib/components/SystemStatus.svelte';
  import CryptoStatus from $lib/components/CryptoStatus.svelte';

  let vms: any[] = [];
  let systemInfo: any = null;
  let cryptoStatus: any = null;

  onMount(async () => {
    vms = await invoke('list_vms');
    systemInfo = await invoke('get_system_info');
    cryptoStatus = await invoke('get_crypto_status');
  });
</script>

<div class="space-y-6">
  <h1 class="text-2xl font-bold text-white">Dashboard</h1>
  
  <div class="grid grid-cols-1 md:grid-cols-3 gap-6">
    <SystemStatus {systemInfo} />
    <CryptoStatus {cryptoStatus} />
  </div>
  
  <div class="bg-gray-800 rounded-lg p-6">
    <h2 class="text-xl font-semibold text-white mb-4">Virtual Machines</h2>
    <VmList {vms} />
  </div>
</div>
