ALTER TABLE shadow_projection_checkpoints
    DROP COLUMN IF EXISTS lease_until,
    DROP COLUMN IF EXISTS lease_owner;
