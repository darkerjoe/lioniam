-- M2 authz base tables
CREATE TABLE IF NOT EXISTS platform_admins (
    user_id UUID PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    granted_by_user_id UUID NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS roles (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants (id) ON DELETE RESTRICT,
    code TEXT NOT NULL,
    name TEXT NOT NULL,
    description TEXT NULL,
    is_system BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT roles_tenant_code_key UNIQUE (tenant_id, code)
);

CREATE TABLE IF NOT EXISTS role_permissions (
    role_id UUID NOT NULL REFERENCES roles (id) ON DELETE CASCADE,
    permission_id UUID NOT NULL REFERENCES permissions (id) ON DELETE RESTRICT,
    PRIMARY KEY (role_id, permission_id)
);

CREATE TABLE IF NOT EXISTS invitation_roles (
    invitation_id UUID NOT NULL REFERENCES invitations (id) ON DELETE CASCADE,
    role_id UUID NOT NULL REFERENCES roles (id) ON DELETE RESTRICT,
    PRIMARY KEY (invitation_id, role_id)
);

CREATE TABLE IF NOT EXISTS role_bindings (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants (id) ON DELETE RESTRICT,
    subject_type TEXT NOT NULL CHECK (subject_type IN ('user', 'service', 'agent')),
    subject_id UUID NOT NULL,
    role_id UUID NOT NULL REFERENCES roles (id) ON DELETE RESTRICT,
    granted_by_user_id UUID NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT role_bindings_unique_key UNIQUE (tenant_id, subject_type, subject_id, role_id)
);

CREATE INDEX IF NOT EXISTS role_bindings_subject_idx ON role_bindings (subject_type, subject_id);
CREATE INDEX IF NOT EXISTS role_bindings_tenant_role_idx ON role_bindings (tenant_id, role_id);

CREATE TABLE IF NOT EXISTS resource_grants (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants (id) ON DELETE RESTRICT,
    resource_type TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    subject_type TEXT NOT NULL CHECK (subject_type IN ('user', 'service', 'agent')),
    subject_id UUID NOT NULL,
    permission_key TEXT NOT NULL REFERENCES permissions (permission_key) ON DELETE RESTRICT,
    granted_by_user_id UUID NULL,
    expires_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT resource_grants_unique_key UNIQUE (tenant_id, resource_type, resource_id, subject_type, subject_id, permission_key)
);

CREATE INDEX IF NOT EXISTS resource_grants_subject_idx ON resource_grants (tenant_id, subject_type, subject_id);
CREATE INDEX IF NOT EXISTS resource_grants_resource_idx ON resource_grants (tenant_id, resource_type, resource_id);

CREATE TABLE IF NOT EXISTS authz_revisions (
    tenant_id UUID PRIMARY KEY REFERENCES tenants (id) ON DELETE CASCADE,
    revision BIGINT NOT NULL DEFAULT 1,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
