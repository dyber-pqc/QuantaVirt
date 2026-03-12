<script lang="ts">
  import { activeTab } from '$lib/stores/navigation';

  export let tabs: { id: string; label: string }[] = [];

  function setTab(id: string) {
    activeTab.set(id);
  }

  $: current = $activeTab;
</script>

<div class="flex flex-col h-full overflow-hidden">
  <!-- Tab bar -->
  <div class="tab-bar flex-shrink-0">
    {#each tabs as tab}
      <button
        class="tab-item"
        class:active={current === tab.id}
        on:click={() => setTab(tab.id)}
      >
        {tab.label}
      </button>
    {/each}
  </div>

  <!-- Tab content — parent controls visibility via $activeTab -->
  <div class="flex-1 overflow-y-auto">
    <slot />
  </div>
</div>
