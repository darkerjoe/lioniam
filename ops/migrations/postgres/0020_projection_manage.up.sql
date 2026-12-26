-- Seed the Liongo projection management permission and grant it to existing tenant admins.
INSERT INTO resource_types (id, app_id, key, description) VALUES
    ('019b0000-0000-7000-8000-000000000209', '019b0000-0000-7000-8000-000000000001', 'projection', 'Liongo projection operations')
ON CONFLICT (app_id, key) DO UPDATE SET description = EXCLUDED.description;

INSERT INTO permissions (id, app_id, permission_key, resource_type, action, description) VALUES
    ('019b0000-0000-7000-8000-000000000110', '019b0000-0000-7000-8000-000000000001', 'iam.projection.manage', 'iam.projection', 'manage', 'Rebuild and replay Liongo projection read models')
ON CONFLICT (permission_key) DO UPDATE SET
    resource_type = EXCLUDED.resource_type,
    action = EXCLUDED.action,
    description = EXCLUDED.description;

INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id
FROM roles r
JOIN permissions p ON p.permission_key = 'iam.projection.manage'
WHERE r.code = 'tenant_admin'
ON CONFLICT DO NOTHING;
