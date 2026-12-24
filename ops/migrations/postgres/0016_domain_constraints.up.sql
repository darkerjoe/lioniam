-- Database-level defense for the core domain invariants.
-- These checks complement, but do not replace, the Go aggregates.

ALTER TABLE applications
    ADD CONSTRAINT applications_timestamps_check CHECK (updated_at >= created_at),
    ADD CONSTRAINT applications_slug_format_check CHECK (slug ~ '^[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?$'),
    ADD CONSTRAINT applications_branding_object_check CHECK (jsonb_typeof(branding) = 'object'),
    ADD CONSTRAINT applications_claim_policy_object_check CHECK (jsonb_typeof(claim_policy) = 'object'),
    ADD CONSTRAINT applications_system_or_client_config_check CHECK (
        is_system OR (
            client_type IS NOT NULL
            AND token_endpoint_auth_method IS NOT NULL
            AND cardinality(allowed_grant_types) > 0
            AND cardinality(allowed_scopes) > 0
        )
    ),
    ADD CONSTRAINT applications_public_client_contract_check CHECK (
        is_system OR client_type IS DISTINCT FROM 'public' OR (
            token_endpoint_auth_method = 'none'
            AND require_pkce
            AND NOT ('client_credentials' = ANY(allowed_grant_types))
        )
    ),
    ADD CONSTRAINT applications_confidential_client_contract_check CHECK (
        is_system OR client_type IS DISTINCT FROM 'confidential' OR token_endpoint_auth_method IN ('client_secret_basic', 'client_secret_post')
    ),
    ADD CONSTRAINT applications_refresh_requires_auth_code_check CHECK (
        is_system OR NOT ('refresh_token' = ANY(allowed_grant_types)) OR 'authorization_code' = ANY(allowed_grant_types)
    ),
    ADD CONSTRAINT applications_auth_code_redirect_required_check CHECK (
        is_system OR NOT (allowed_grant_types && ARRAY['authorization_code', 'refresh_token']::text[]) OR cardinality(redirect_uris) > 0
    );

ALTER TABLE users
    ADD CONSTRAINT users_timestamps_check CHECK (updated_at >= created_at),
    ADD CONSTRAINT users_email_present_check CHECK (char_length(btrim(email)) > 0),
    ADD CONSTRAINT users_display_name_length_check CHECK (char_length(display_name) BETWEEN 1 AND 100),
    ADD CONSTRAINT users_profile_claims_object_check CHECK (jsonb_typeof(profile_claims) = 'object');

ALTER TABLE tenants
    ADD CONSTRAINT tenants_timestamps_check CHECK (updated_at >= created_at),
    ADD CONSTRAINT tenants_name_length_check CHECK (char_length(name) BETWEEN 1 AND 100),
    ADD CONSTRAINT tenants_slug_format_check CHECK (slug ~ '^[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?$'),
    ADD CONSTRAINT tenants_settings_object_check CHECK (jsonb_typeof(settings) = 'object');

ALTER TABLE application_requests
    ADD CONSTRAINT application_requests_timestamps_check CHECK (updated_at >= created_at),
    ADD CONSTRAINT application_requests_name_length_check CHECK (char_length(name) BETWEEN 1 AND 100),
    ADD CONSTRAINT application_requests_slug_format_check CHECK (slug ~ '^[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?$'),
    ADD CONSTRAINT application_requests_grants_present_check CHECK (cardinality(allowed_grant_types) > 0),
    ADD CONSTRAINT application_requests_scopes_present_check CHECK (cardinality(allowed_scopes) > 0),
    ADD CONSTRAINT application_requests_catalog_object_check CHECK (permission_catalog IS NULL OR jsonb_typeof(permission_catalog) = 'object');
