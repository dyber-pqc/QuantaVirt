<script lang="ts">
  export let label: string;
  export let used: number;
  export let total: number;
  export let unit = '';

  $: pct = total > 0 ? Math.round((used / total) * 100) : 0;
  $: color = pct > 90 ? 'bg-red-500' : pct > 70 ? 'bg-yellow-500' : 'bg-quantum-500';
</script>

<div class="bg-gray-800 rounded-lg p-4">
  <div class="flex justify-between items-center mb-2">
    <span class="text-sm text-gray-400">{label}</span>
    <span class="text-sm text-white font-medium">{pct}%</span>
  </div>
  <div class="w-full bg-gray-700 rounded-full h-2 mb-2">
    <div class="{color} h-2 rounded-full transition-all" style="width: {pct}%"></div>
  </div>
  <div class="text-xs text-gray-500">{used}{unit} / {total}{unit}</div>
</div>
