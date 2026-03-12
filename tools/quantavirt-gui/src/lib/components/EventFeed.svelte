<script lang="ts">
  import type { EventInfo } from '$lib/api/client';

  export let events: EventInfo[] = [];

  function formatTime(ts: string): string {
    try {
      const d = new Date(ts);
      return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    } catch {
      return ts;
    }
  }

  const icons: Record<string, string> = {
    host: '&#x1F4BB;',
    vm: '&#x1F5A5;',
    disk: '&#x1F4BE;',
    migration: '&#x1F69A;',
  };
</script>

<div class="bg-gray-800 rounded-lg p-4">
  <h3 class="text-sm font-semibold text-white mb-3">Recent Events</h3>
  {#if events.length === 0}
    <p class="text-sm text-gray-500">No events yet</p>
  {:else}
    <div class="space-y-2 max-h-64 overflow-y-auto">
      {#each events.slice(0, 20) as ev}
        <div class="flex items-start gap-2 text-xs">
          <span class="text-gray-500 whitespace-nowrap">{formatTime(ev.timestamp)}</span>
          <span class="text-gray-400">
            <span class="text-white">{ev.entity_type}</span>
            <span class="text-quantum-400">{ev.action}</span>
            {#if ev.details}
              <span class="text-gray-500">— {ev.details}</span>
            {/if}
          </span>
        </div>
      {/each}
    </div>
  {/if}
</div>
