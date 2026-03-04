import { writable } from 'svelte/store';
import type { VmInfo } from $lib/api/client';

export const vms = writable<VmInfo[]>([]);
export const selectedVm = writable<VmInfo | null>(null);
