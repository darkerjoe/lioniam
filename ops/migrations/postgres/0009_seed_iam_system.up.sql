-- Seed the built-in `iam` system application and its permission catalog.
-- IDs are stable and may be referenced by role templates / service code.
INSERT INTO applications (
    app_id, slug, name, status, is_system, client_type, token_endpoint_auth_method,
    allowed_grant_types, redirect_uris, post_logout_redirect_uris, allowed_scopes, branding
) VALUES (
    '019b0000-0000-7000-8000-000000000001', 'iam', 'LionIAM', 'active', TRUE, NULL, NULL,
    '{}', '{}', '{}', '{}', '{"display_name":"LionIAM"}'::jsonb
) ON CONFLICT (app_id) DO UPDATE SET
    slug = EXCLUDED.slug,
    name = EXCLUDED.name,
    status = EXCLUDED.status,
    is_system = TRUE;

INSERT INTO resource_types (id, app_id, key, description) VALUES
    ('019b0000-0000-7000-8000-000000000201', '019b0000-0000-7000-8000-000000000001', 'user', 'Platform user administration'),
    ('019b0000-0000-7000-8000-000000000202', '019b0000-0000-7000-8000-000000000001', 'member', 'Tenant membership administration'),
    ('019b0000-0000-7000-8000-000000000203', '019b0000-0000-7000-8000-000000000001', 'registration', 'Registration review'),
    ('019b0000-0000-7000-8000-000000000204', '019b0000-0000-7000-8000-000000000001', 'role', 'Role and role binding administration'),
    ('019b0000-0000-7000-8000-000000000205', '019b0000-0000-7000-8000-000000000001', 'grant', 'Resource ACL administration'),
    ('019b0000-0000-7000-8000-000000000206', '019b0000-0000-7000-8000-000000000001', 'application', 'Application and credential administration'),
    ('019b0000-0000-7000-8000-000000000207', '019b0000-0000-7000-8000-000000000001', 'audit', 'Audit log access'),
    ('019b0000-0000-7000-8000-000000000208', '019b0000-0000-7000-8000-000000000001', 'platform_admin', 'Platform administrator management')
ON CONFLICT (app_id, key) DO UPDATE SET description = EXCLUDED.description;

INSERT INTO permissions (id, app_id, permission_key, resource_type, action, description) VALUES
    ('019b0000-0000-7000-8000-000000000101', '019b0000-0000-7000-8000-000000000001', 'iam.user.manage', 'iam.user', 'manage', 'Manage platform users'),
    ('019b0000-0000-7000-8000-000000000102', '019b0000-0000-7000-8000-000000000001', 'iam.member.manage', 'iam.member', 'manage', 'Manage tenant members and invitations'),
    ('019b0000-0000-7000-8000-000000000103', '019b0000-0000-7000-8000-000000000001', 'iam.registration.review', 'iam.registration', 'review', 'Review registration requests'),
    ('019b0000-0000-7000-8000-000000000104', '019b0000-0000-7000-8000-000000000001', 'iam.role.manage', 'iam.role', 'manage', 'Manage roles and role bindings'),
    ('019b0000-0000-7000-8000-000000000105', '019b0000-0000-7000-8000-000000000001', 'iam.grant.manage', 'iam.grant', 'manage', 'Manage resource ACLs'),
    ('019b0000-0000-7000-8000-000000000106', '019b0000-0000-7000-8000-000000000001', 'iam.application.manage', 'iam.application', 'manage', 'Manage applications and credentials'),
    ('019b0000-0000-7000-8000-000000000107', '019b0000-0000-7000-8000-000000000001', 'iam.application.review', 'iam.application', 'review', 'Review application requests'),
    ('019b0000-0000-7000-8000-000000000108', '019b0000-0000-7000-8000-000000000001', 'iam.audit.read', 'iam.audit', 'read', 'Read audit events'),
    ('019b0000-0000-7000-8000-000000000109', '019b0000-0000-7000-8000-000000000001', 'iam.platform_admin.manage', 'iam.platform_admin', 'manage', 'Manage platform administrators')
ON CONFLICT (permission_key) DO UPDATE SET
    resource_type = EXCLUDED.resource_type,
    action = EXCLUDED.action,
    description = EXCLUDED.description;
