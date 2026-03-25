-- Migration 018: Add GPU passthrough and cloud-init columns to VMs table
ALTER TABLE vms ADD COLUMN IF NOT EXISTS gpu_device TEXT;
ALTER TABLE vms ADD COLUMN IF NOT EXISTS cloud_init_hostname TEXT;
ALTER TABLE vms ADD COLUMN IF NOT EXISTS cloud_init_ssh_keys TEXT;
