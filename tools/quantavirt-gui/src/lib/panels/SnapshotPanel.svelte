<!--
  QuantaVirt GUI — Snapshot Management Panel
  File: tools/quantavirt-gui/src/lib/panels/SnapshotPanel.svelte
  Copyright (c) 2024 Dyber, Inc.
  SPDX-License-Identifier: Apache-2.0 OR GPL-2.0

  Manages VM snapshots: list, create, restore, delete.
-->

<script lang="ts">
  import { onMount } from 'svelte';
  import { apiGet, apiPost, apiDel } from '$lib/api/client';
  import StatusBadge from '$lib/components/StatusBadge.svelte';

  export let vmId: string;

  interface Snapshot {
    id: string;
    name: string;
    description: string;
    state: string;
    created_at: string;
    size_bytes: number;
  }

  let snapshots: Snapshot[] = [];
  let loading = true;
  let error: string | null = null;
  let showCreateDialog = false;
  let newSnapshotName = '';
  let newSnapshotDesc = '';
  let creating = false;

  async function fetchSnapshots() {
    try {
      loading = true;
      error = null;
      const result = await apiGet(`/api/v1/vms/${vmId}/snapshots`);
      if (Array.isArray(result)) {
        snapshots = result;
      } else if (result && 'data' in result) {
        snapshots = (result as any).data;
      }
    } catch (err) {
      error = err instanceof Error ? err.message : 'Failed to load snapshots';
    } finally {
      loading = false;
    }
  }

  async function createSnapshot() {
    if (!newSnapshotName.trim()) return;

    try {
      creating = true;
      await apiPost(`/api/v1/vms/${vmId}/snapshots`, {
        name: newSnapshotName.trim(),
        description: newSnapshotDesc.trim(),
      });
      showCreateDialog = false;
      newSnapshotName = '';
      newSnapshotDesc = '';
      await fetchSnapshots();
    } catch (err) {
      error = err instanceof Error ? err.message : 'Failed to create snapshot';
    } finally {
      creating = false;
    }
  }

  async function restoreSnapshot(snapshotId: string) {
    if (!confirm('Restore this snapshot? The current VM state will be replaced.')) {
      return;
    }

    try {
      await apiPost(`/api/v1/vms/${vmId}/snapshots/${snapshotId}/restore`, {});
      error = null;
    } catch (err) {
      error = err instanceof Error ? err.message : 'Failed to restore snapshot';
    }
  }

  async function deleteSnapshot(snapshotId: string) {
    if (!confirm('Delete this snapshot? This action cannot be undone.')) {
      return;
    }

    try {
      await apiDel(`/api/v1/vms/${vmId}/snapshots/${snapshotId}`);
      snapshots = snapshots.filter((s) => s.id !== snapshotId);
    } catch (err) {
      error = err instanceof Error ? err.message : 'Failed to delete snapshot';
    }
  }

  function formatSize(bytes: number): string {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1048576) return `${(bytes / 1024).toFixed(1)} KB`;
    if (bytes < 1073741824) return `${(bytes / 1048576).toFixed(1)} MB`;
    return `${(bytes / 1073741824).toFixed(1)} GB`;
  }

  function formatDate(iso: string): string {
    return new Date(iso).toLocaleString();
  }

  onMount(fetchSnapshots);
</script>

<div class="snapshot-panel">
  <div class="panel-header">
    <h3>Snapshots</h3>
    <button class="btn-create" on:click={() => (showCreateDialog = true)}>
      + Create Snapshot
    </button>
  </div>

  {#if error}
    <div class="error-banner">{error}</div>
  {/if}

  {#if showCreateDialog}
    <div class="create-dialog">
      <h4>Create Snapshot</h4>
      <label>
        Name
        <input type="text" bind:value={newSnapshotName} placeholder="e.g., before-upgrade" />
      </label>
      <label>
        Description (optional)
        <textarea bind:value={newSnapshotDesc} placeholder="Describe this snapshot..." rows="2"></textarea>
      </label>
      <div class="dialog-actions">
        <button on:click={() => (showCreateDialog = false)} class="btn-cancel">Cancel</button>
        <button on:click={createSnapshot} class="btn-confirm" disabled={creating || !newSnapshotName.trim()}>
          {creating ? 'Creating...' : 'Create'}
        </button>
      </div>
    </div>
  {/if}

  {#if loading}
    <div class="loading">Loading snapshots...</div>
  {:else if snapshots.length === 0}
    <div class="empty-state">No snapshots for this VM.</div>
  {:else}
    <table class="snapshot-table">
      <thead>
        <tr>
          <th>Name</th>
          <th>Description</th>
          <th>State</th>
          <th>Size</th>
          <th>Created</th>
          <th>Actions</th>
        </tr>
      </thead>
      <tbody>
        {#each snapshots as snap}
          <tr>
            <td class="snap-name">{snap.name}</td>
            <td class="snap-desc">{snap.description || '-'}</td>
            <td><StatusBadge status={snap.state} /></td>
            <td>{formatSize(snap.size_bytes)}</td>
            <td>{formatDate(snap.created_at)}</td>
            <td class="snap-actions">
              <button on:click={() => restoreSnapshot(snap.id)} class="btn-restore" title="Restore">
                Restore
              </button>
              <button on:click={() => deleteSnapshot(snap.id)} class="btn-delete" title="Delete">
                Delete
              </button>
            </td>
          </tr>
        {/each}
      </tbody>
    </table>
  {/if}
</div>

<style>
  .snapshot-panel {
    padding: 16px;
  }

  .panel-header {
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-bottom: 16px;
  }

  .panel-header h3 {
    margin: 0;
    color: #e0e0e0;
  }

  .btn-create {
    padding: 6px 16px;
    background: #2980b9;
    color: white;
    border: none;
    border-radius: 4px;
    cursor: pointer;
    font-size: 13px;
  }

  .error-banner {
    padding: 8px 12px;
    background: #3d0000;
    color: #ff6b6b;
    border-radius: 4px;
    margin-bottom: 12px;
    font-size: 13px;
  }

  .create-dialog {
    background: #16213e;
    border: 1px solid #0f3460;
    border-radius: 8px;
    padding: 16px;
    margin-bottom: 16px;
  }

  .create-dialog h4 {
    margin: 0 0 12px 0;
    color: #e0e0e0;
  }

  .create-dialog label {
    display: block;
    margin-bottom: 8px;
    font-size: 13px;
    color: #a0a0a0;
  }

  .create-dialog input,
  .create-dialog textarea {
    width: 100%;
    padding: 6px 8px;
    background: #1a1a2e;
    border: 1px solid #0f3460;
    border-radius: 4px;
    color: #e0e0e0;
    font-size: 13px;
    margin-top: 4px;
  }

  .dialog-actions {
    display: flex;
    justify-content: flex-end;
    gap: 8px;
    margin-top: 12px;
  }

  .btn-cancel { background: #555; color: white; border: none; padding: 6px 12px; border-radius: 4px; cursor: pointer; }
  .btn-confirm { background: #2ecc71; color: white; border: none; padding: 6px 12px; border-radius: 4px; cursor: pointer; }
  .btn-confirm:disabled { opacity: 0.5; cursor: not-allowed; }

  .loading, .empty-state {
    text-align: center;
    padding: 32px;
    color: #888;
    font-size: 14px;
  }

  .snapshot-table {
    width: 100%;
    border-collapse: collapse;
    font-size: 13px;
  }

  .snapshot-table th {
    text-align: left;
    padding: 8px;
    border-bottom: 1px solid #0f3460;
    color: #a0a0a0;
    font-weight: 600;
  }

  .snapshot-table td {
    padding: 8px;
    border-bottom: 1px solid #1a1a2e;
    color: #e0e0e0;
  }

  .snap-name { font-weight: 500; }
  .snap-desc { color: #888; max-width: 200px; overflow: hidden; text-overflow: ellipsis; }

  .snap-actions { display: flex; gap: 4px; }

  .btn-restore { background: #2980b9; color: white; border: none; padding: 3px 8px; border-radius: 3px; cursor: pointer; font-size: 12px; }
  .btn-delete { background: #c0392b; color: white; border: none; padding: 3px 8px; border-radius: 3px; cursor: pointer; font-size: 12px; }
</style>
