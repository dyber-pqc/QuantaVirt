<script lang="ts">
  export let state: string;

  const colors: Record<string, string> = {
    running: 'bg-green-900 text-green-300',
    online: 'bg-green-900 text-green-300',
    completed: 'bg-green-900 text-green-300',
    stopped: 'bg-red-900/60 text-red-300',
    offline: 'bg-gray-700 text-gray-400',
    failed: 'bg-red-900 text-red-300 font-bold',
    error: 'bg-red-900 text-red-300 font-bold',
    paused: 'bg-yellow-900 text-yellow-300',
    maintenance: 'bg-yellow-900 text-yellow-300',
    creating: 'bg-blue-900 text-blue-300',
    in_progress: 'bg-blue-900 text-blue-300',
    registering: 'bg-blue-900 text-blue-300',
    pending: 'bg-blue-900 text-blue-300',
    attached: 'bg-quantum-900 text-quantum-300',
    detached: 'bg-gray-700 text-gray-300',
  };

  $: cls = colors[state] || 'bg-gray-700 text-gray-300';
</script>

<span class="px-2 py-0.5 rounded text-xs font-medium {cls}">{state}</span>
