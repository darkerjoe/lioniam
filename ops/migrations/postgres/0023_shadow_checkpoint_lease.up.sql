-- Lease columns for multi-worker shadow projection ownership.
ALTER TABLE shadow_projection_checkpoints
    ADD COLUMN IF NOT EXISTS lease_owner TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS lease_until TIMESTAMPTZ NULL;
