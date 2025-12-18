<script lang="ts">
  import '../app.css';
  import Sidebar from $lib/components/Sidebar.svelte';
  import Header from $lib/components/Header.svelte';
</script>

<div class="flex h-screen bg-gray-900">
  <Sidebar />
  <div class="flex-1 flex flex-col overflow-hidden">
    <Header />
    <main class="flex-1 overflow-y-auto p-6">
      <slot />
    </main>
  </div>
</div>
