<script lang="ts">
  import { invoke } from '@tauri-apps/api/tauri';
  import { Play, Square, Trash2 } from 'lucide-svelte';
  
  export let vms: any[] = [];
  
  async function startVm(id: string) {
    await invoke('start_vm', { id });
  }
  
  async function stopVm(id: string) {
    await invoke('stop_vm', { id });
  }
</script>

<div class="overflow-x-auto">
  <table class="w-full">
    <thead>
      <tr class="text-left text-gray-400 border-b border-gray-700">
        <th class="pb-3">Name</th>
        <th class="pb-3">State</th>
        <th class="pb-3">vCPUs</th>
        <th class="pb-3">Memory</th>
        <th class="pb-3">Actions</th>
      </tr>
    </thead>
    <tbody>
      {#each vms as vm}
        <tr class="border-b border-gray-700">
          <td class="py-3 text-white">{vm.name}</td>
          <td class="py-3">
            <span class="px-2 py-1 rounded text-xs {vm.state === 'running' ? 'bg-green-900 text-green-300' : 'bg-gray-700 text-gray-300'}">
              {vm.state}
            </span>
          </td>
          <td class="py-3 text-gray-300">{vm.vcpus}</td>
          <td class="py-3 text-gray-300">{vm.memory_mb} MB</td>
          <td class="py-3">
            <div class="flex gap-2">
              <button on:click={() => startVm(vm.id)} class="p-1 text-green-400 hover:text-green-300">
                <Play size={16} />
              </button>
              <button on:click={() => stopVm(vm.id)} class="p-1 text-red-400 hover:text-red-300">
                <Square size={16} />
              </button>
              <button class="p-1 text-gray-400 hover:text-gray-300">
                <Trash2 size={16} />
              </button>
            </div>
          </td>
        </tr>
      {/each}
    </tbody>
  </table>
</div>
