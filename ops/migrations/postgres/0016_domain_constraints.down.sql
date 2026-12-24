ALTER TABLE application_requests
    DROP CONSTRAINT IF EXISTS application_requests_catalog_object_check,
    DROP CONSTRAINT IF EXISTS application_requests_scopes_present_check,
    DROP CONSTRAINT IF EXISTS application_requests_grants_present_check,
    DROP CONSTRAINT IF EXISTS application_requests_slug_format_check,
    DROP CONSTRAINT IF EXISTS application_requests_name_length_check,
    DROP CONSTRAINT IF EXISTS application_requests_timestamps_check;

ALTER TABLE tenants
    DROP CONSTRAINT IF EXISTS tenants_settings_object_check,
    DROP CONSTRAINT IF EXISTS tenants_slug_format_check,
    DROP CONSTRAINT IF EXISTS tenants_name_length_check,
    DROP CONSTRAINT IF EXISTS tenants_timestamps_check;

ALTER TABLE users
    DROP CONSTRAINT IF EXISTS users_profile_claims_object_check,
    DROP CONSTRAINT IF EXISTS users_display_name_length_check,
    DROP CONSTRAINT IF EXISTS users_email_present_check,
    DROP CONSTRAINT IF EXISTS users_timestamps_check;

ALTER TABLE applications
    DROP CONSTRAINT IF EXISTS applications_auth_code_redirect_required_check,
    DROP CONSTRAINT IF EXISTS applications_refresh_requires_auth_code_check,
    DROP CONSTRAINT IF EXISTS applications_confidential_client_contract_check,
    DROP CONSTRAINT IF EXISTS applications_public_client_contract_check,
    DROP CONSTRAINT IF EXISTS applications_system_or_client_config_check,
    DROP CONSTRAINT IF EXISTS applications_claim_policy_object_check,
    DROP CONSTRAINT IF EXISTS applications_branding_object_check,
    DROP CONSTRAINT IF EXISTS applications_slug_format_check,
    DROP CONSTRAINT IF EXISTS applications_timestamps_check;
