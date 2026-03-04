<script lang="ts">
  import { Home, Server, HardDrive, Network, Shield, Settings } from 'lucide-svelte';
</script>

<aside class="w-64 bg-gray-800 border-r border-gray-700">
  <div class="p-4 border-b border-gray-700">
    <h1 class="text-xl font-bold text-quantum-500">QuantaVirt</h1>
    <p class="text-sm text-gray-400">PQC Hypervisor</p>
  </div>
  
  <nav class="p-4 space-y-2">
    <a href="/" class="flex items-center gap-3 px-4 py-2 rounded-lg bg-gray-700 text-white">
      <Home size={20} />
      Dashboard
    </a>
    <a href="/vms" class="flex items-center gap-3 px-4 py-2 rounded-lg text-gray-300 hover:bg-gray-700">
      <Server size={20} />
      Virtual Machines
    </a>
    <a href="/storage" class="flex items-center gap-3 px-4 py-2 rounded-lg text-gray-300 hover:bg-gray-700">
      <HardDrive size={20} />
      Storage
    </a>
    <a href="/network" class="flex items-center gap-3 px-4 py-2 rounded-lg text-gray-300 hover:bg-gray-700">
      <Network size={20} />
      Network
    </a>
    <a href="/security" class="flex items-center gap-3 px-4 py-2 rounded-lg text-gray-300 hover:bg-gray-700">
      <Shield size={20} />
      Security
    </a>
    <a href="/settings" class="flex items-center gap-3 px-4 py-2 rounded-lg text-gray-300 hover:bg-gray-700">
      <Settings size={20} />
      Settings
    </a>
  </nav>
</aside>
