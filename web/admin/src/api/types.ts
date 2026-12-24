export type PageMeta = {
  page: number;
  size: number;
  total: number;
  pages: number;
};

export type PageResult<T> = {
  items: T[];
  meta: PageMeta;
};

export type AdminMe = {
  user_id: string;
  display_name: string;
  platform_admin: boolean;
  tenants: TenantAccess[];
};

export type TenantAccess = {
  tenant_id: string;
  name: string;
  permissions: string[];
};

export type UserStatus = 'pending' | 'active' | 'disabled' | 'pending_deletion' | 'deleted';

export type AdminUser = {
  id: string;
  email: string;
  email_verified: boolean;
  email_verified_at: string | null;
  display_name: string;
  profile_claims: Record<string, string>;
  locale: string | null;
  timezone: string | null;
  status: UserStatus;
  last_login_at: string | null;
  created_at: string;
  updated_at: string;
  disabled_at: string | null;
  deleted_at: string | null;
};

export type RegistrationStatus =
  | 'pending_email_verification'
  | 'pending_review'
  | 'approved_pending_activation'
  | 'completed'
  | 'rejected'
  | 'cancelled'
  | 'expired';

export type RegistrationRequest = {
  id: string;
  email: string;
  display_name: string;
  requested_tenant_id: string | null;
  source_app_id: string | null;
  status: RegistrationStatus;
  email_verified_at: string | null;
  reviewed_by_user_id: string | null;
  reviewed_at: string | null;
  reject_reason: string | null;
  created_user_id: string | null;
  expires_at: string | null;
  created_at: string;
  updated_at: string;
};

export type TenantStatus = 'active' | 'disabled' | 'pending_deletion' | 'deleted';

export type Tenant = {
  id: string;
  name: string;
  slug: string;
  status: TenantStatus;
  created_at: string;
  updated_at: string;
  deleted_at: string | null;
};

export type MembershipStatus = 'active' | 'disabled' | 'removed';

export type Member = {
  id: string;
  tenant_id: string;
  user_id: string;
  user: {
    id: string;
    email: string;
    display_name: string;
    status: UserStatus;
  };
  status: MembershipStatus;
  is_home: boolean;
  joined_at: string | null;
  created_at: string;
  updated_at: string;
};

export type InvitationStatus = 'pending' | 'accepted' | 'revoked' | 'expired';

export type Invitation = {
  id: string;
  tenant_id: string;
  email: string;
  status: InvitationStatus;
  invited_by_user_id: string | null;
  accepted_by_user_id: string | null;
  role_ids: string[];
  expires_at: string;
  created_at: string;
  accepted_at: string | null;
  revoked_at: string | null;
};

export type ApplicationStatus = 'active' | 'disabled';

export type Application = {
  app_id: string;
  slug: string;
  name: string;
  status: ApplicationStatus;
  is_system: boolean;
  client_type: 'confidential' | 'public' | null;
  token_endpoint_auth_method: 'client_secret_basic' | 'client_secret_post' | 'none' | null;
  allowed_grant_types: string[];
  redirect_uris: string[];
  post_logout_redirect_uris: string[];
  allowed_scopes: string[];
  claim_policy: Record<string, unknown>;
  branding: Record<string, unknown>;
  created_by_user_id: string | null;
  created_at: string;
  updated_at: string;
};

export type ApplicationEvent = {
  event_id: string;
  app_id: string;
  event_type: string;
  payload: Record<string, unknown>;
  occurred_at: string;
  projected_at: string;
};

export type ApplicationRequestStatus = 'pending_review' | 'approved' | 'rejected' | 'cancelled';

export type ApplicationRequest = {
  id: string;
  applicant_user_id: string;
  name: string;
  slug: string;
  redirect_uris: string[];
  post_logout_redirect_uris: string[];
  allowed_grant_types: string[];
  allowed_scopes: string[];
  permission_catalog: Record<string, unknown> | null;
  status: ApplicationRequestStatus;
  reviewer_user_id: string | null;
  reviewed_at: string | null;
  reject_reason: string | null;
  created_app_id: string | null;
  created_at: string;
  updated_at: string;
};

export type AppSecret = {
  id: string;
  app_id: string;
  secret_prefix: string;
  status: 'active' | 'retired' | 'revoked';
  created_at: string;
  expires_at: string | null;
  retired_at: string | null;
  created_by_user_id: string | null;
};

export type Permission = {
  id: string;
  app_id: string;
  permission_key: string;
  resource_type: string;
  action: string;
  description: string | null;
  created_at: string;
};

export type ResourceType = {
  id: string;
  app_id: string;
  key: string;
  description: string | null;
  created_at: string;
};

export type Role = {
  id: string;
  tenant_id: string;
  code: string;
  name: string;
  description: string;
  is_system: boolean;
  permission_ids: string[];
  created_at: string;
  updated_at: string;
};

export type RoleBinding = {
  id: string;
  tenant_id: string;
  subject_type: string;
  subject_id: string;
  role_id: string;
  granted_by_user_id: string | null;
  created_at: string;
  role?: Role;
};

export type ResourceGrant = {
  id: string;
  tenant_id: string;
  resource_type: string;
  resource_id: string;
  subject_type: string;
  subject_id: string;
  permission_key: string;
  granted_by_user_id: string | null;
  expires_at: string | null;
  created_at: string;
};

export type AuditEvent = {
  id: string;
  occurred_at: string;
  tenant_id: string | null;
  app_id: string | null;
  actor_type: string;
  actor_id: string | null;
  actor_ip: string | null;
  action: string;
  target_type: string | null;
  target_id: string | null;
  result: string;
  reason: string | null;
  request_id: string | null;
  metadata: Record<string, unknown> | null;
};

export type PlatformAdmin = {
  user_id: string;
  granted_by_user_id: string | null;
  created_at: string;
  display_name: string;
  email: string;
};
