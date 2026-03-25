-- Migration 017: Add ISO path and disk size columns to VMs table
ALTER TABLE vms ADD COLUMN IF NOT EXISTS iso_path TEXT;
ALTER TABLE vms ADD COLUMN IF NOT EXISTS disk_size_gb INTEGER DEFAULT 20;
