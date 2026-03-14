// ===========================================================================
// QuantaVirt GUI — Navigation Store (Proxmox-style tree selection)
// File: tools/quantavirt-gui/src/lib/stores/navigation.ts
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================

import { writable, derived } from 'svelte/store';

export type NodeType = 'datacenter' | 'node' | 'vm' | 'storage' | 'network' | 'security' | 'settings' | 'ha' | 'alerts' | 'drs' | 'images' | 'dr' | 'san' | 'sdn' | 'guest';

export interface TreeSelection {
  type: NodeType;
  id: string | null;
  label: string;
  parentId?: string | null;
  tab?: string;
}

// Current selected tree node
export const selection = writable<TreeSelection>({
  type: 'datacenter',
  id: null,
  label: 'Datacenter',
  tab: 'summary',
});

// Active tab within the selected node's content panel
export const activeTab = writable<string>('summary');

// Expanded tree nodes (by id)
export const expandedNodes = writable<Set<string>>(new Set(['datacenter']));

// Breadcrumb path derived from selection
export const breadcrumb = derived(selection, ($sel) => {
  const crumbs: { label: string; type: NodeType; id: string | null }[] = [
    { label: 'Datacenter', type: 'datacenter', id: null },
  ];
  if ($sel.type === 'node') {
    crumbs.push({ label: $sel.label, type: 'node', id: $sel.id });
  } else if ($sel.type === 'vm') {
    if ($sel.parentId) {
      crumbs.push({ label: 'Node', type: 'node', id: $sel.parentId });
    }
    crumbs.push({ label: $sel.label, type: 'vm', id: $sel.id });
  } else if ($sel.type !== 'datacenter') {
    crumbs.push({ label: $sel.label, type: $sel.type, id: $sel.id });
  }
  return crumbs;
});

// Helper to select a tree node
export function selectNode(type: NodeType, id: string | null, label: string, parentId?: string | null) {
  selection.set({ type, id, label, parentId, tab: 'summary' });
  activeTab.set('summary');
}

// Helper to toggle tree node expansion
export function toggleExpand(nodeId: string) {
  expandedNodes.update((set) => {
    const next = new Set(set);
    if (next.has(nodeId)) {
      next.delete(nodeId);
    } else {
      next.add(nodeId);
    }
    return next;
  });
}
