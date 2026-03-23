<script lang="ts">
  import { Plus, Play, Square, Trash2, ArrowRightLeft, RefreshCw, Bell, Monitor } from 'lucide-svelte';
  import { selection, breadcrumb, selectNode } from '$lib/stores/navigation';
  import { createEventDispatcher } from 'svelte';

  const dispatch = createEventDispatcher();

  $: sel = $selection;
  $: crumbs = $breadcrumb;

  function handleAction(action: string) {
    dispatch('action', { action, selection: sel });
  }
</script>

<header class="h-10 bg-pve-header border-b border-pve-header-border flex items-center px-3 gap-2 flex-shrink-0">
  <!-- Breadcrumbs -->
  <nav class="flex items-center gap-1 text-xs min-w-0 flex-shrink">
    {#each crumbs as crumb, i}
      {#if i > 0}
        <span class="text-pve-text-muted">/</span>
      {/if}
      <button
        class="text-pve-text-secondary hover:text-pve-text-primary truncate max-w-[120px]"
        class:text-white={i === crumbs.length - 1}
        class:font-medium={i === crumbs.length - 1}
        on:click={() => selectNode(crumb.type, crumb.id, crumb.label)}
      >
        {crumb.label}
      </button>
    {/each}
  </nav>

  <!-- Spacer -->
  <div class="flex-1"></div>

  <!-- Context actions based on selection type -->
  <div class="flex items-center gap-1">
    {#if sel.type === 'datacenter'}
      <button class="pve-btn-primary flex items-center gap-1" on:click={() => handleAction('create-vm')}>
        <Plus size={12} />
        <span>Create VM</span>
      </button>
      <button class="pve-btn-default flex items-center gap-1" on:click={() => handleAction('register-host')}>
        <Plus size={12} />
        <span>Add Host</span>
      </button>
    {:else if sel.type === 'node'}
      <button class="pve-btn-primary flex items-center gap-1" on:click={() => handleAction('create-vm')}>
        <Plus size={12} />
        <span>Create VM</span>
      </button>
    {:else if sel.type === 'vm'}
      <button class="pve-btn-success flex items-center gap-1" on:click={() => handleAction('start-vm')}>
        <Play size={12} />
        <span>Start</span>
      </button>
      <button class="pve-btn-warning flex items-center gap-1" on:click={() => handleAction('stop-vm')}>
        <Square size={12} />
        <span>Stop</span>
      </button>
      <button class="flex items-center gap-1 px-2 py-1 text-xs rounded bg-purple-600 hover:bg-purple-500 text-white" on:click={() => handleAction('console-vm')}>
        <Monitor size={12} />
        <span>Console</span>
      </button>
      <button class="pve-btn-default flex items-center gap-1" on:click={() => handleAction('migrate-vm')}>
        <ArrowRightLeft size={12} />
        <span>Migrate</span>
      </button>
      <button class="pve-btn-danger flex items-center gap-1" on:click={() => handleAction('delete-vm')}>
        <Trash2 size={12} />
        <span>Delete</span>
      </button>
    {:else if sel.type === 'storage'}
      <button class="pve-btn-primary flex items-center gap-1" on:click={() => handleAction('create-disk')}>
        <Plus size={12} />
        <span>Create Disk</span>
      </button>
    {/if}

    <div class="w-px h-5 bg-pve-border-light mx-1"></div>

    <button class="p-1.5 text-pve-text-muted hover:text-pve-text-primary rounded hover:bg-pve-bg-card-hover" on:click={() => handleAction('refresh')}>
      <RefreshCw size={14} />
    </button>
    <button class="p-1.5 text-pve-text-muted hover:text-pve-text-primary rounded hover:bg-pve-bg-card-hover relative">
      <Bell size={14} />
    </button>

    <div class="w-px h-5 bg-pve-border-light mx-1"></div>

    <slot name="user" />
  </div>
</header>
