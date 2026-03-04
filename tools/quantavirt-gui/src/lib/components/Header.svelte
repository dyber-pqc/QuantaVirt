<script lang="ts">
  import { Bell, User } from 'lucide-svelte';
</script>

<header class="h-16 bg-gray-800 border-b border-gray-700 flex items-center justify-between px-6">
  <div class="flex items-center gap-4">
    <input 
      type="search" 
      placeholder="Search..." 
      class="bg-gray-700 border-gray-600 rounded-lg px-4 py-2 text-sm text-white placeholder-gray-400 focus:outline-none focus:ring-2 focus:ring-quantum-500"
    />
  </div>
  
  <div class="flex items-center gap-4">
    <button class="p-2 text-gray-400 hover:text-white">
      <Bell size={20} />
    </button>
    <button class="p-2 text-gray-400 hover:text-white">
      <User size={20} />
    </button>
  </div>
</header>
