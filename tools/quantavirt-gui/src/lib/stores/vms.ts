import { writable } from 'svelte/store';
import type { VmInfo, HostInfo } from '$lib/api/client';

export const vms = writable<VmInfo[]>([]);
export const hosts = writable<HostInfo[]>([]);
export const selectedVm = writable<VmInfo | null>(null);
