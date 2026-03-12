<script lang="ts">
  // Root page — content is now rendered by the layout based on tree selection.
  // This page is intentionally empty as the Proxmox-style layout handles
  // all content rendering through panels selected via the tree sidebar.
  //
  // The layout component (+layout.svelte) renders the appropriate panel
  // (DatacenterPanel, NodePanel, VmPanel, etc.) based on the current
  // selection in the navigation store.
</script>

<!-- Content is rendered by +layout.svelte based on tree selection -->
