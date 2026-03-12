<script lang="ts">
  import { Home, Server, HardDrive, Network, Shield, Settings, ArrowRightLeft, Monitor } from 'lucide-svelte';
  import { page } from '$app/stores';

  const links = [
    { href: '/', label: 'Dashboard', icon: Home },
    { href: '/hosts', label: 'Hosts', icon: Monitor },
    { href: '/vms', label: 'Virtual Machines', icon: Server },
    { href: '/storage', label: 'Storage', icon: HardDrive },
    { href: '/network', label: 'Network', icon: Network },
    { href: '/migrations', label: 'Migrations', icon: ArrowRightLeft },
    { href: '/security', label: 'Security', icon: Shield },
    { href: '/settings', label: 'Settings', icon: Settings },
  ];

  $: currentPath = $page.url.pathname;
</script>

<aside class="w-64 bg-gray-800 border-r border-gray-700 flex flex-col">
  <div class="p-4 border-b border-gray-700">
    <h1 class="text-xl font-bold text-quantum-500">QuantaVirt</h1>
    <p class="text-xs text-gray-400">PQC Hypervisor Management</p>
  </div>
  
  <nav class="p-3 space-y-1 flex-1">
    {#each links as link}
      {@const active = link.href === '/' ? currentPath === '/' : currentPath.startsWith(link.href)}
      <a
        href={link.href}
        class="flex items-center gap-3 px-3 py-2 rounded-lg text-sm transition-colors
          {active ? 'bg-gray-700 text-white' : 'text-gray-400 hover:bg-gray-700/50 hover:text-gray-200'}"
      >
        <svelte:component this={link.icon} size={18} />
        {link.label}
      </a>
    {/each}
  </nav>

  <div class="p-3 border-t border-gray-700">
    <div class="flex items-center gap-2 px-3 py-2">
      <div class="w-2 h-2 rounded-full bg-green-400"></div>
      <span class="text-xs text-gray-400">PQC-TLS Active</span>
    </div>
  </div>
</aside>
