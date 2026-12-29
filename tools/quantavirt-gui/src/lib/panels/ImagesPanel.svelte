<script context="module" lang="ts">
  import { get, writable } from 'svelte/store';
  import { uploadImage } from '$lib/api/client';
  import { isAuthenticated } from '$lib/stores/auth';

  // Outside the panel, so that an upload goes on and is still shown when the
  // user looks at something else in the meantime.
  const upload = writable<{ name: string; percent: number; controller: AbortController } | null>(null);

  const uploadError = writable('');

  /** Returns whether it worked. */
  async function runUpload(file: File, name: string): Promise<boolean> {
    const controller = new AbortController();
    const progress = (percent: number) => upload.set({ name, percent, controller });
    progress(0);
    uploadError.set('');
    try {
      await uploadImage(file, name, progress, controller.signal);
      return true;
    } catch (e: any) {
      uploadError.set(e.message || 'Upload failed');
      return false;
    } finally {
      upload.set(null);
    }
  }

  isAuthenticated.subscribe((loggedIn) => {
    if (!loggedIn) get(upload)?.controller.abort();
  });
</script>

<script lang="ts">
  import { onMount } from 'svelte';
  import { listImages, getImage, createImage, deleteImage, getRegistrySummary, listTemplates, deployTemplate } from '$lib/api/client';
  import type { ImageInfo, RegistrySummary, TemplateInfo } from '$lib/api/client';
  import { activeTab } from '$lib/stores/navigation';

  let images: ImageInfo[] = [];
  let templates: TemplateInfo[] = [];
  let summary: RegistrySummary | null = null;
  let error = '';
  let filterType = '';
  let searchQuery = '';
  let deployName = '';
  let deployingId = '';

  // ISO Upload
  let showIsoUpload = $upload !== null || $uploadError !== '';
  let isoFile: File | null = null;
  let isoName = '';

  function handleFileSelect(e: Event) {
    const target = e.target as HTMLInputElement;
    if (target.files && target.files.length > 0) {
      isoFile = target.files[0];
      if (!isoName) {
        isoName = isoFile.name.replace(/\.iso$/i, '');
      }
    }
  }

  async function handleIsoUpload() {
    if (!isoFile) return;
    if (await runUpload(isoFile, isoName || isoFile.name)) {
      showIsoUpload = false;
      isoFile = null;
      isoName = '';
    }
  }

  // Upload form
  let showUpload = false;
  let newName = '';
  let newVersion = '1.0';
  let newType = 'template';
  let newFormat = 'qcow2';
  let newSize = 0;
  let newDescription = '';
  let newTags = '';

  async function loadTemplates() {
    try {
      templates = await listTemplates();
    } catch {
      templates = [];
    }
  }

  async function handleDeploy(templateId: string) {
    if (!deployName.trim()) {
      error = 'VM name is required for deploy';
      return;
    }
    try {
      await deployTemplate(templateId, deployName.trim());
      deployName = '';
      deployingId = '';
      await load();
    } catch (e: any) {
      error = e.message || 'Deploy failed';
    }
  }

  async function load() {
    try {
      [images, summary] = await Promise.all([
        listImages(filterType || undefined),
        getRegistrySummary(),
      ]);
      await loadTemplates();
      error = '';
    } catch (e: any) {
      error = e.message || 'Failed to load images';
    }
  }

  onMount(() => {
    load();
    let uploading = false;
    return upload.subscribe((u) => {
      if (uploading && !u) load();
      uploading = u !== null;
    });
  });
  export function refresh() { load(); }

  async function handleCreate() {
    try {
      await createImage({
        name: newName,
        version: newVersion,
        image_type: newType,
        format: newFormat,
        size_bytes: newSize * 1024 * 1024, // MB to bytes
        description: newDescription || null,
        tags: newTags,
      });
      showUpload = false;
      newName = '';
      newDescription = '';
      newTags = '';
      await load();
    } catch (e: any) {
      error = e.message;
    }
  }

  async function handleDelete(id: string) {
    try {
      await deleteImage(id);
      await load();
    } catch (e: any) {
      error = e.message;
    }
  }

  async function handleFilterChange() {
    await load();
  }

  function formatSize(bytes: number): string {
    if (bytes === 0) return '0 B';
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
    return `${(bytes / (1024 * 1024 * 1024)).toFixed(1)} GB`;
  }

  function formatTime(ts: string): string {
    try {
      const d = new Date(ts);
      return d.toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
    } catch { return ts; }
  }

  function typeColor(type: string): string {
    if (type === 'template') return 'bg-quantum-900 text-quantum-300';
    if (type === 'iso') return 'bg-blue-900 text-blue-300';
    if (type === 'snapshot') return 'bg-yellow-900 text-yellow-300';
    if (type === 'backup') return 'bg-green-900 text-green-300';
    return 'bg-gray-800 text-gray-400';
  }

  $: tab = $activeTab;
  $: filteredImages = searchQuery
    ? images.filter(i => i.name.toLowerCase().includes(searchQuery.toLowerCase()) ||
                         (i.description || '').toLowerCase().includes(searchQuery.toLowerCase()))
    : images;

  const tabs = [
    { id: 'summary', label: 'Gallery' },
    { id: 'list', label: 'Table View' },
    { id: 'templates', label: 'Templates' },
  ];
</script>

<!-- Tab bar -->
<div class="tab-bar flex-shrink-0">
  {#each tabs as t}
    <button class="tab-item" class:active={tab === t.id} on:click={() => activeTab.set(t.id)}>
      {t.label}
    </button>
  {/each}
</div>

<!-- Content -->
<div class="flex-1 overflow-y-auto p-4">
  {#if error}
    <div class="bg-red-900/40 border border-red-800 rounded p-3 mb-4">
      <p class="text-red-300 text-xs">{error}</p>
    </div>
  {/if}

  <!-- Summary Cards + Controls -->
  {#if summary}
    <div class="grid grid-cols-2 lg:grid-cols-5 gap-3 mb-4">
      <div class="bg-pve-bg-card rounded p-3 border border-pve-border">
        <div class="text-2xs text-pve-text-muted uppercase tracking-wide mb-1">Total Images</div>
        <div class="text-lg font-bold text-white">{summary.total_images}</div>
      </div>
      <div class="bg-pve-bg-card rounded p-3 border border-pve-border">
        <div class="text-2xs text-pve-text-muted uppercase tracking-wide mb-1">Templates</div>
        <div class="text-lg font-bold text-quantum-400">{summary.templates}</div>
      </div>
      <div class="bg-pve-bg-card rounded p-3 border border-pve-border">
        <div class="text-2xs text-pve-text-muted uppercase tracking-wide mb-1">ISOs</div>
        <div class="text-lg font-bold text-blue-400">{summary.isos}</div>
      </div>
      <div class="bg-pve-bg-card rounded p-3 border border-pve-border">
        <div class="text-2xs text-pve-text-muted uppercase tracking-wide mb-1">Snapshots</div>
        <div class="text-lg font-bold text-yellow-400">{summary.snapshots}</div>
      </div>
      <div class="bg-pve-bg-card rounded p-3 border border-pve-border">
        <div class="text-2xs text-pve-text-muted uppercase tracking-wide mb-1">Total Size</div>
        <div class="text-sm font-bold text-white">{formatSize(summary.total_size_bytes)}</div>
      </div>
    </div>
  {/if}

  <!-- Toolbar -->
  <div class="flex items-center gap-3 mb-4">
    <input
      bind:value={searchQuery}
      type="search"
      placeholder="Search images..."
      class="flex-1 bg-gray-800 border border-pve-border text-xs text-white rounded px-2 py-1 placeholder-pve-text-muted focus:outline-none focus:ring-1 focus:ring-quantum-500"
    />
    <select
      bind:value={filterType}
      on:change={handleFilterChange}
      class="bg-gray-800 border border-pve-border text-xs text-white rounded px-2 py-1 focus:outline-none focus:ring-1 focus:ring-quantum-500"
    >
      <option value="">All Types</option>
      <option value="template">Templates</option>
      <option value="iso">ISOs</option>
      <option value="snapshot">Snapshots</option>
      <option value="backup">Backups</option>
    </select>
    <button
      class="text-2xs px-3 py-1 rounded bg-blue-700 text-white hover:bg-blue-600"
      on:click={() => { showIsoUpload = !showIsoUpload; if (showIsoUpload) showUpload = false; }}
    >
      {showIsoUpload ? 'Hide' : 'Upload ISO'}
    </button>
    <button
      class="text-2xs px-3 py-1 rounded bg-quantum-700 text-white hover:bg-quantum-600"
      on:click={() => { showUpload = !showUpload; if (showUpload) showIsoUpload = false; }}
    >
      {showUpload ? 'Cancel' : '+ Register Image'}
    </button>
  </div>

  <!-- ISO Upload Form -->
  {#if showIsoUpload}
    <div class="bg-pve-bg-card rounded p-4 border border-pve-border mb-4">
      <h4 class="text-xs font-semibold text-white mb-3">Upload ISO Image</h4>
      <div class="grid grid-cols-1 gap-3">
        <div>
          <label class="block text-2xs text-pve-text-muted mb-1">ISO Name</label>
          <input bind:value={isoName} class="w-full bg-gray-800 border border-pve-border text-xs text-white rounded px-2 py-1 focus:outline-none focus:ring-1 focus:ring-quantum-500" placeholder="e.g. ubuntu-24.04-server" />
        </div>
        <div>
          <label class="block text-2xs text-pve-text-muted mb-1">ISO File</label>
          <input
            id="iso-file"
            type="file"
            accept=".iso"
            on:change={handleFileSelect}
            class="w-full bg-gray-800 border border-pve-border text-xs text-white rounded px-2 py-1 file:mr-2 file:py-0.5 file:px-2 file:rounded file:border-0 file:text-2xs file:bg-blue-800 file:text-blue-200 hover:file:bg-blue-700"
          />
        </div>
        {#if $uploadError}
          <p id="iso-error" class="text-red-300 text-xs" role="alert">{$uploadError}</p>
        {/if}
        {#if $upload}
          <div>
            <div class="flex items-center justify-between text-2xs text-pve-text-muted mb-1">
              <span>{$upload.percent < 100 ? `Uploading ${$upload.name}...` : `Storing ${$upload.name}...`}</span>
              <span>{Math.floor($upload.percent)}%</span>
            </div>
            <div class="w-full bg-gray-700 rounded-full h-1.5">
              <div class="bg-blue-500 h-1.5 rounded-full transition-all" style="width: {$upload.percent}%"></div>
            </div>
          </div>
        {/if}
        <div class="flex justify-end gap-2">
          {#if $upload}
            <button
              class="text-xs px-4 py-1 rounded bg-gray-700 text-gray-300 hover:bg-gray-600"
              on:click={() => $upload?.controller.abort()}
            >
              Cancel upload
            </button>
          {/if}
          <button
            class="text-xs px-4 py-1 rounded bg-blue-700 text-white hover:bg-blue-600 disabled:opacity-50"
            disabled={!isoFile || $upload !== null}
            on:click={handleIsoUpload}
          >
            {$upload ? 'Uploading...' : 'Upload'}
          </button>
        </div>
      </div>
    </div>
  {/if}

  <!-- Upload Form -->
  {#if showUpload}
    <div class="bg-pve-bg-card rounded p-4 border border-pve-border mb-4">
      <h4 class="text-xs font-semibold text-white mb-3">Register New Image</h4>
      <div class="grid grid-cols-2 gap-3">
        <div>
          <label class="block text-2xs text-pve-text-muted mb-1">Name</label>
          <input bind:value={newName} class="w-full bg-gray-800 border border-pve-border text-xs text-white rounded px-2 py-1 focus:outline-none focus:ring-1 focus:ring-quantum-500" placeholder="e.g. ubuntu-24.04" />
        </div>
        <div>
          <label class="block text-2xs text-pve-text-muted mb-1">Version</label>
          <input bind:value={newVersion} class="w-full bg-gray-800 border border-pve-border text-xs text-white rounded px-2 py-1 focus:outline-none focus:ring-1 focus:ring-quantum-500" />
        </div>
        <div>
          <label class="block text-2xs text-pve-text-muted mb-1">Type</label>
          <select bind:value={newType} class="w-full bg-gray-800 border border-pve-border text-xs text-white rounded px-2 py-1 focus:outline-none focus:ring-1 focus:ring-quantum-500">
            <option value="template">Template</option>
            <option value="iso">ISO</option>
            <option value="snapshot">Snapshot</option>
            <option value="backup">Backup</option>
          </select>
        </div>
        <div>
          <label class="block text-2xs text-pve-text-muted mb-1">Format</label>
          <select bind:value={newFormat} class="w-full bg-gray-800 border border-pve-border text-xs text-white rounded px-2 py-1 focus:outline-none focus:ring-1 focus:ring-quantum-500">
            <option value="qcow2">QCOW2</option>
            <option value="raw">Raw</option>
            <option value="iso">ISO</option>
            <option value="vmdk">VMDK</option>
          </select>
        </div>
        <div>
          <label class="block text-2xs text-pve-text-muted mb-1">Size (MB)</label>
          <input bind:value={newSize} type="number" min="0" class="w-full bg-gray-800 border border-pve-border text-xs text-white rounded px-2 py-1 focus:outline-none focus:ring-1 focus:ring-quantum-500" />
        </div>
        <div>
          <label class="block text-2xs text-pve-text-muted mb-1">Tags (comma-separated)</label>
          <input bind:value={newTags} class="w-full bg-gray-800 border border-pve-border text-xs text-white rounded px-2 py-1 focus:outline-none focus:ring-1 focus:ring-quantum-500" placeholder="e.g. linux, ubuntu, 24.04" />
        </div>
        <div class="col-span-2">
          <label class="block text-2xs text-pve-text-muted mb-1">Description</label>
          <input bind:value={newDescription} class="w-full bg-gray-800 border border-pve-border text-xs text-white rounded px-2 py-1 focus:outline-none focus:ring-1 focus:ring-quantum-500" placeholder="Optional description" />
        </div>
        <div class="col-span-2 flex justify-end">
          <button
            class="text-xs px-4 py-1 rounded bg-green-700 text-white hover:bg-green-600 disabled:opacity-50"
            disabled={!newName}
            on:click={handleCreate}
          >
            Register Image
          </button>
        </div>
      </div>
    </div>
  {/if}

  {#if tab === 'summary'}
    <!-- Gallery View -->
    <div class="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
      {#each filteredImages as img}
        <div class="bg-pve-bg-card rounded border border-pve-border p-3 hover:border-quantum-700 transition-colors">
          <div class="flex items-start justify-between mb-2">
            <div>
              <h4 class="text-xs font-semibold text-white">{img.name}</h4>
              <span class="text-2xs text-pve-text-muted">v{img.version}</span>
            </div>
            <span class="px-1.5 py-0.5 rounded text-2xs {typeColor(img.image_type)}">{img.image_type}</span>
          </div>
          {#if img.description}
            <p class="text-2xs text-pve-text-muted mb-2 line-clamp-2">{img.description}</p>
          {/if}
          {#if img.file_path}
            <p class="text-2xs text-pve-text-muted font-mono break-all mb-2">{img.file_path}</p>
          {/if}
          <div class="flex items-center justify-between text-2xs text-pve-text-muted">
            <span>{img.format.toUpperCase()} | {formatSize(img.size_bytes)}</span>
            <span>{formatTime(img.created_at)}</span>
          </div>
          {#if img.tags}
            <div class="flex flex-wrap gap-1 mt-2">
              {#each img.tags.split(',').filter(Boolean) as tag}
                <span class="px-1 py-0 bg-gray-800 text-gray-400 rounded text-2xs">{tag.trim()}</span>
              {/each}
            </div>
          {/if}
          <div class="flex justify-end mt-2">
            <button
              class="text-2xs px-2 py-0.5 rounded bg-red-900/50 text-red-300 hover:bg-red-900"
              on:click={() => handleDelete(img.id)}
            >
              Delete
            </button>
          </div>
        </div>
      {:else}
        <div class="col-span-3 text-center py-8">
          <p class="text-pve-text-muted text-xs">No images found</p>
        </div>
      {/each}
    </div>

  {:else if tab === 'list'}
    <!-- Table View -->
    <div class="bg-pve-bg-card rounded border border-pve-border overflow-hidden">
      <table class="w-full">
        <thead>
          <tr class="text-left text-2xs text-pve-text-muted border-b border-pve-border bg-pve-bg-card">
            <th class="px-3 py-2 font-medium">Name</th>
            <th class="px-3 py-2 font-medium">Version</th>
            <th class="px-3 py-2 font-medium">Type</th>
            <th class="px-3 py-2 font-medium">Format</th>
            <th class="px-3 py-2 font-medium">Size</th>
            <th class="px-3 py-2 font-medium">Created</th>
            <th class="px-3 py-2 font-medium">Actions</th>
          </tr>
        </thead>
        <tbody>
          {#each filteredImages as img}
            <tr class="border-b border-pve-border/50 hover:bg-pve-bg-card-hover text-xs">
              <td class="px-3 py-2 text-white font-medium">{img.name}</td>
              <td class="px-3 py-2 text-pve-text-secondary">{img.version}</td>
              <td class="px-3 py-2">
                <span class="px-1.5 py-0.5 rounded text-2xs {typeColor(img.image_type)}">{img.image_type}</span>
              </td>
              <td class="px-3 py-2 text-pve-text-muted font-mono text-2xs">{img.format}</td>
              <td class="px-3 py-2 text-pve-text-secondary">{formatSize(img.size_bytes)}</td>
              <td class="px-3 py-2 text-pve-text-muted text-2xs">{formatTime(img.created_at)}</td>
              <td class="px-3 py-2">
                <button
                  class="text-2xs px-2 py-0.5 rounded bg-red-900/50 text-red-300 hover:bg-red-900"
                  on:click={() => handleDelete(img.id)}
                >
                  Delete
                </button>
              </td>
            </tr>
          {:else}
            <tr><td colspan="7" class="px-3 py-6 text-center text-pve-text-muted text-xs">No images</td></tr>
          {/each}
        </tbody>
      </table>
    </div>

  {:else if tab === 'templates'}
    <!-- Templates View -->
    <div class="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
      {#each templates as tpl}
        <div class="bg-pve-bg-card rounded border border-pve-border p-3 hover:border-quantum-700 transition-colors">
          <div class="flex items-start justify-between mb-2">
            <div>
              <h4 class="text-xs font-semibold text-white">{tpl.name}</h4>
              <span class="text-2xs text-pve-text-muted">Source: {tpl.source_vm_id.slice(0, 8)}</span>
            </div>
            <span class="px-1.5 py-0.5 rounded text-2xs bg-quantum-900 text-quantum-300">template</span>
          </div>
          {#if tpl.description}
            <p class="text-2xs text-pve-text-muted mb-2 line-clamp-2">{tpl.description}</p>
          {/if}
          <div class="flex items-center gap-3 text-2xs text-pve-text-muted mb-2">
            <span>{tpl.vcpus} vCPUs</span>
            <span>{tpl.memory_mb} MB</span>
            {#if tpl.disk_size_gb}
              <span>{tpl.disk_size_gb} GB disk</span>
            {/if}
            {#if tpl.pqc_enabled}
              <span class="text-green-400">PQC</span>
            {/if}
          </div>
          <div class="text-2xs text-pve-text-muted mb-2">{formatTime(tpl.created_at)}</div>
          {#if deployingId === tpl.id}
            <div class="flex items-center gap-2">
              <input
                bind:value={deployName}
                placeholder="New VM name"
                class="flex-1 bg-gray-800 border border-pve-border text-xs text-white rounded px-2 py-1 focus:outline-none focus:ring-1 focus:ring-quantum-500"
              />
              <button
                class="text-2xs px-2 py-1 rounded bg-green-700 text-white hover:bg-green-600"
                on:click={() => handleDeploy(tpl.id)}
              >
                Create
              </button>
              <button
                class="text-2xs px-2 py-1 rounded bg-gray-700 text-gray-300 hover:bg-gray-600"
                on:click={() => { deployingId = ''; deployName = ''; }}
              >
                Cancel
              </button>
            </div>
          {:else}
            <div class="flex justify-end">
              <button
                class="text-2xs px-3 py-1 rounded bg-quantum-700 text-white hover:bg-quantum-600"
                on:click={() => { deployingId = tpl.id; deployName = tpl.name + '-vm'; }}
              >
                Deploy
              </button>
            </div>
          {/if}
        </div>
      {:else}
        <div class="col-span-3 text-center py-8">
          <p class="text-pve-text-muted text-xs">No templates found. Save a stopped VM as a template from the VMs page.</p>
        </div>
      {/each}
    </div>
  {/if}
</div>
