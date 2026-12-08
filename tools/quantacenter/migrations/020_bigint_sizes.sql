-- QuantaCenter migration 020: 64-bit byte counts and quotas
--
-- These columns were created as INTEGER (32-bit), while the code reads and
-- writes them as 64-bit values. Every insert or read of them failed against
-- PostgreSQL/FortressQL, and byte counts over 2 GiB could not be stored at
-- all (vm_templates.disk_size_bytes even defaulted to 10 GiB). Widening is
-- lossless, and re-running ALTER ... TYPE BIGINT on a BIGINT column is a
-- no-op, so this is safe on every start.

ALTER TABLE disks
    ALTER COLUMN size_bytes TYPE BIGINT;

ALTER TABLE images
    ALTER COLUMN size_bytes TYPE BIGINT;

ALTER TABLE san_pools
    ALTER COLUMN total_bytes TYPE BIGINT,
    ALTER COLUMN used_bytes  TYPE BIGINT;

ALTER TABLE san_pool_members
    ALTER COLUMN capacity_bytes TYPE BIGINT,
    ALTER COLUMN used_bytes     TYPE BIGINT;

ALTER TABLE san_volumes
    ALTER COLUMN size_bytes TYPE BIGINT;

ALTER TABLE snapshots
    ALTER COLUMN size_bytes TYPE BIGINT;

ALTER TABLE vm_templates
    ALTER COLUMN disk_size_bytes TYPE BIGINT;

ALTER TABLE quotas
    ALTER COLUMN hard_limit TYPE BIGINT,
    ALTER COLUMN used       TYPE BIGINT;
