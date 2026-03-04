import { invoke } from '@tauri-apps/api/tauri';

export interface VmInfo {
  id: string;
  name: string;
  state: string;
  vcpus: number;
  memory_mb: number;
}

export async function listVms(): Promise<VmInfo[]> {
  return invoke('list_vms');
}

export async function getVm(id: string): Promise<VmInfo> {
  return invoke('get_vm', { id });
}

export async function startVm(id: string): Promise<void> {
  return invoke('start_vm', { id });
}

export async function stopVm(id: string): Promise<void> {
  return invoke('stop_vm', { id });
}

export async function createVm(name: string, vcpus: number, memoryMb: number): Promise<VmInfo> {
  return invoke('create_vm', { name, vcpus, memoryMb });
}

export async function deleteVm(id: string): Promise<void> {
  return invoke('delete_vm', { id });
}
