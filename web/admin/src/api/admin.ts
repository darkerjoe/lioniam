import { apiPage, apiRequest, withQuery } from './client';
import type {
  AdminMe,
  AdminUser,
  AppSecret,
  Application,
  ApplicationEvent,
  ApplicationRequest,
  AuditEvent,
  Invitation,
  Member,
  PageResult,
  Permission,
  PlatformAdmin,
  RegistrationRequest,
  ResourceGrant,
  ResourceType,
  Role,
  RoleBinding,
  Tenant,
} from './types';

type PageParams = { page?: number; size?: number };

export function getAdminMe() {
  return apiRequest<AdminMe>('/v1/admin/me');
}

export function listUsers(params: { query?: string; status?: string } & PageParams): Promise<PageResult<AdminUser>> {
  return apiPage<AdminUser>(withQuery('/v1/admin/users', params));
}

export function getUser(userId: string) {
  return apiRequest<AdminUser>(`/v1/admin/users/${encodeURIComponent(userId)}`);
}

export function updateUserProfile(userId: string, body: {
  display_name?: string;
  locale?: string;
  timezone?: string;
  profile_claims?: Record<string, string>;
}) {
  return apiRequest<AdminUser>(`/v1/admin/users/${encodeURIComponent(userId)}`, {
    method: 'PATCH', body: JSON.stringify(body),
  });
}

export function disableUser(userId: string) {
  return apiRequest<AdminUser>(`/v1/admin/users/${encodeURIComponent(userId)}/disable`, { method: 'POST' });
}

export function enableUser(userId: string) {
  return apiRequest<AdminUser>(`/v1/admin/users/${encodeURIComponent(userId)}/enable`, { method: 'POST' });
}

export function deleteUser(userId: string) {
  return apiRequest<AdminUser>(`/v1/admin/users/${encodeURIComponent(userId)}/delete`, { method: 'POST' });
}

export function listRegistrationRequests(
  params: { status?: string; tenantId?: string } & PageParams,
): Promise<PageResult<RegistrationRequest>> {
  return apiPage<RegistrationRequest>(withQuery('/v1/admin/registration-requests', {
    status: params.status, tenant_id: params.tenantId, page: params.page, size: params.size,
  }));
}

export function getRegistrationRequest(id: string) {
  return apiRequest<RegistrationRequest>(`/v1/admin/registration-requests/${encodeURIComponent(id)}`);
}

export function approveRegistration(id: string, body: { tenant_id?: string; role_ids?: string[]; note?: string }) {
  return apiRequest<RegistrationRequest>(`/v1/admin/registration-requests/${encodeURIComponent(id)}/approve`, {
    method: 'POST',
    body: JSON.stringify(body),
  });
}

export function rejectRegistration(id: string, reason: string) {
  return apiRequest<RegistrationRequest>(`/v1/admin/registration-requests/${encodeURIComponent(id)}/reject`, {
    method: 'POST',
    body: JSON.stringify({ reason }),
  });
}

export function listTenants(params: { status?: string } & PageParams): Promise<PageResult<Tenant>> {
  return apiPage<Tenant>(withQuery('/v1/admin/tenants', params));
}

export function createTenant(body: { name: string; slug: string }) {
  return apiRequest<Tenant>('/v1/admin/tenants', { method: 'POST', body: JSON.stringify(body) });
}

export function getTenant(tenantId: string) {
  return apiRequest<Tenant>(`/v1/admin/tenants/${encodeURIComponent(tenantId)}`);
}

export function updateTenant(
  tenantId: string,
  body: { name?: string; status?: 'active' | 'disabled' },
) {
  return apiRequest<Tenant>(`/v1/admin/tenants/${encodeURIComponent(tenantId)}`, {
    method: 'PATCH',
    body: JSON.stringify(body),
  });
}

export function listMembers(tenantId: string, params: PageParams): Promise<PageResult<Member>> {
  return apiPage<Member>(withQuery(`/v1/admin/tenants/${encodeURIComponent(tenantId)}/members`, params));
}

export function addMember(tenantId: string, body: { user_id?: string; email?: string; role_ids?: string[] }) {
  return apiRequest<Member>(`/v1/admin/tenants/${encodeURIComponent(tenantId)}/members`, {
    method: 'POST',
    body: JSON.stringify(body),
  });
}

export function updateMember(
  tenantId: string,
  userId: string,
  body: { status?: 'active' | 'disabled'; role_ids?: string[] },
) {
  return apiRequest<Member>(`/v1/admin/tenants/${encodeURIComponent(tenantId)}/members/${encodeURIComponent(userId)}`, {
    method: 'PATCH',
    body: JSON.stringify(body),
  });
}

export function removeMember(tenantId: string, userId: string) {
  return apiRequest<Record<string, never>>(
    `/v1/admin/tenants/${encodeURIComponent(tenantId)}/members/${encodeURIComponent(userId)}`,
    { method: 'DELETE' },
  );
}

export function listInvitations(
  tenantId: string,
  params: { status?: string } & PageParams,
): Promise<PageResult<Invitation>> {
  return apiPage<Invitation>(withQuery(`/v1/admin/tenants/${encodeURIComponent(tenantId)}/invitations`, params));
}

export function createInvitation(
  tenantId: string,
  body: { email: string; role_ids?: string[]; expires_in?: number },
) {
  return apiRequest<{ invitation_id: string; invitation: Invitation }>(
    `/v1/admin/tenants/${encodeURIComponent(tenantId)}/invitations`,
    { method: 'POST', body: JSON.stringify(body) },
  );
}

export function revokeInvitation(tenantId: string, invitationId: string) {
  return apiRequest<Record<string, never>>(
    `/v1/admin/tenants/${encodeURIComponent(tenantId)}/invitations/${encodeURIComponent(invitationId)}/revoke`,
    { method: 'POST' },
  );
}

export function listPermissions(params: { tenantId?: string; appId?: string } = {}) {
  return apiRequest<Permission[]>(withQuery('/v1/admin/permissions', {
    tenant_id: params.tenantId, app_id: params.appId,
  }));
}

export function listTenantRoles(tenantId: string, params: PageParams): Promise<PageResult<Role>> {
  return apiPage<Role>(withQuery(`/v1/admin/tenants/${encodeURIComponent(tenantId)}/roles`, params));
}

export function getTenantRole(tenantId: string, roleId: string) {
  return apiRequest<Role>(`/v1/admin/tenants/${encodeURIComponent(tenantId)}/roles/${encodeURIComponent(roleId)}`);
}

export function createTenantRole(
  tenantId: string,
  body: { code: string; name: string; description?: string; permission_ids?: string[] },
) {
  return apiRequest<Role>(`/v1/admin/tenants/${encodeURIComponent(tenantId)}/roles`, {
    method: 'POST', body: JSON.stringify(body),
  });
}

export function updateTenantRole(
  tenantId: string,
  roleId: string,
  body: { name?: string; description?: string },
) {
  return apiRequest<Role>(`/v1/admin/tenants/${encodeURIComponent(tenantId)}/roles/${encodeURIComponent(roleId)}`, {
    method: 'PATCH', body: JSON.stringify(body),
  });
}

export function setTenantRolePermissions(tenantId: string, roleId: string, permissionIds: string[]) {
  return apiRequest<Role>(
    `/v1/admin/tenants/${encodeURIComponent(tenantId)}/roles/${encodeURIComponent(roleId)}/permissions`,
    { method: 'PUT', body: JSON.stringify({ permission_ids: permissionIds }) },
  );
}

export function deleteTenantRole(tenantId: string, roleId: string) {
  return apiRequest<Record<string, never>>(
    `/v1/admin/tenants/${encodeURIComponent(tenantId)}/roles/${encodeURIComponent(roleId)}`,
    { method: 'DELETE' },
  );
}

export function listRoleBindings(
  tenantId: string,
  params: { subjectId?: string; roleId?: string } & PageParams,
): Promise<PageResult<RoleBinding>> {
  return apiPage<RoleBinding>(withQuery(`/v1/admin/tenants/${encodeURIComponent(tenantId)}/role-bindings`, {
    subject_id: params.subjectId, role_id: params.roleId, page: params.page, size: params.size,
  }));
}

export function createRoleBinding(tenantId: string, body: { subject_id: string; role_id: string }) {
  return apiRequest<RoleBinding>(`/v1/admin/tenants/${encodeURIComponent(tenantId)}/role-bindings`, {
    method: 'POST', body: JSON.stringify(body),
  });
}

export function deleteRoleBinding(tenantId: string, bindingId: string) {
  return apiRequest<Record<string, never>>(
    `/v1/admin/tenants/${encodeURIComponent(tenantId)}/role-bindings/${encodeURIComponent(bindingId)}`,
    { method: 'DELETE' },
  );
}

export function listTenantGrants(tenantId: string, params: PageParams): Promise<PageResult<ResourceGrant>> {
  return apiPage<ResourceGrant>(withQuery(`/v1/admin/tenants/${encodeURIComponent(tenantId)}/grants`, params));
}

export function createTenantGrant(
  tenantId: string,
  body: {
    resource_type: string;
    resource_id: string;
    subject_id: string;
    permission_key: string;
    expires_at?: string;
    acting_user_id?: string;
  },
) {
  return apiRequest<ResourceGrant>(`/v1/admin/tenants/${encodeURIComponent(tenantId)}/grants`, {
    method: 'POST', body: JSON.stringify(body),
  });
}

export function deleteTenantGrant(tenantId: string, grantId: string) {
  return apiRequest<Record<string, never>>(
    `/v1/admin/tenants/${encodeURIComponent(tenantId)}/grants/${encodeURIComponent(grantId)}`,
    { method: 'DELETE' },
  );
}

export function listApplications(params: { status?: string } & PageParams): Promise<PageResult<Application>> {
  return apiPage<Application>(withQuery('/v1/admin/applications', params));
}

export function createApplication(body: {
  name: string;
  slug: string;
  client_type: 'confidential' | 'public';
  token_endpoint_auth_method?: string;
  allowed_grant_types?: string[];
  redirect_uris?: string[];
  post_logout_redirect_uris?: string[];
  allowed_scopes?: string[];
  claim_policy?: Record<string, unknown>;
  branding?: Record<string, unknown>;
}) {
  return apiRequest<{ application: Application; app_secret: string | null }>('/v1/admin/applications', {
    method: 'POST', body: JSON.stringify(body),
  });
}

export function getApplication(appId: string) {
  return apiRequest<Application>(`/v1/admin/applications/${encodeURIComponent(appId)}`);
}

export function updateApplication(
  appId: string,
  body: {
    name?: string;
    token_endpoint_auth_method?: string;
    allowed_grant_types?: string[];
    redirect_uris?: string[];
    post_logout_redirect_uris?: string[];
    allowed_scopes?: string[];
    claim_policy?: Record<string, unknown>;
    branding?: Record<string, unknown>;
  },
) {
  return apiRequest<Application>(`/v1/admin/applications/${encodeURIComponent(appId)}`, {
    method: 'PATCH', body: JSON.stringify(body),
  });
}

export function enableApplication(appId: string) {
  return apiRequest<Application>(`/v1/admin/applications/${encodeURIComponent(appId)}/enable`, { method: 'POST' });
}

export function disableApplication(appId: string) {
  return apiRequest<Application>(`/v1/admin/applications/${encodeURIComponent(appId)}/disable`, { method: 'POST' });
}

export function listApplicationEvents(appId: string, params: ({ event_type?: string } & PageParams) = {}) {
  return apiPage<ApplicationEvent>(withQuery(`/v1/admin/applications/${encodeURIComponent(appId)}/events`, params));
}

export function listApplicationSecrets(appId: string) {
  return apiRequest<AppSecret[]>(`/v1/admin/applications/${encodeURIComponent(appId)}/secrets`);
}

export function createApplicationSecret(appId: string) {
  return apiRequest<{ secret: AppSecret; app_secret: string }>(
    `/v1/admin/applications/${encodeURIComponent(appId)}/secrets`,
    { method: 'POST' },
  );
}

export function retireApplicationSecret(appId: string, secretId: string) {
  return apiRequest<Record<string, never>>(
    `/v1/admin/applications/${encodeURIComponent(appId)}/secrets/${encodeURIComponent(secretId)}/retire`,
    { method: 'POST' },
  );
}

export function revokeApplicationSecret(appId: string, secretId: string) {
  return apiRequest<Record<string, never>>(
    `/v1/admin/applications/${encodeURIComponent(appId)}/secrets/${encodeURIComponent(secretId)}/revoke`,
    { method: 'POST' },
  );
}

export function listResourceTypes(appId: string) {
  return apiRequest<ResourceType[]>(`/v1/admin/applications/${encodeURIComponent(appId)}/resource-types`);
}

export function createResourceType(appId: string, body: { key: string; description?: string }) {
  return apiRequest<ResourceType>(`/v1/admin/applications/${encodeURIComponent(appId)}/resource-types`, {
    method: 'POST', body: JSON.stringify(body),
  });
}

export function createPermission(
  appId: string,
  body: { permission_key: string; resource_type: string; action: string; description?: string },
) {
  return apiRequest<Permission>(`/v1/admin/applications/${encodeURIComponent(appId)}/permissions`, {
    method: 'POST', body: JSON.stringify(body),
  });
}

export function listApplicationRequests(
  params: { status?: string } & PageParams,
): Promise<PageResult<ApplicationRequest>> {
  return apiPage<ApplicationRequest>(withQuery('/v1/admin/application-requests', params));
}

export function approveApplicationRequest(id: string) {
  return apiRequest<{ application: Application; app_secret: string | null }>(
    `/v1/admin/application-requests/${encodeURIComponent(id)}/approve`,
    { method: 'POST' },
  );
}

export function rejectApplicationRequest(id: string, reason: string) {
  return apiRequest<ApplicationRequest>(`/v1/admin/application-requests/${encodeURIComponent(id)}/reject`, {
    method: 'POST', body: JSON.stringify({ reason }),
  });
}

export function listAuditEvents(
  params: {
    tenantId?: string;
    actorType?: string;
    actorId?: string;
    action?: string;
    from?: string;
    to?: string;
  } & PageParams,
): Promise<PageResult<AuditEvent>> {
  return apiPage<AuditEvent>(withQuery('/v1/admin/audit-events', {
    tenant_id: params.tenantId, actor_type: params.actorType, actor_id: params.actorId,
    action: params.action, from: params.from, to: params.to, page: params.page, size: params.size,
  }));
}

export function listPlatformAdmins() {
  return apiRequest<PlatformAdmin[]>('/v1/admin/platform-admins');
}

export function grantPlatformAdmin(userId: string) {
  return apiRequest<PlatformAdmin>('/v1/admin/platform-admins', {
    method: 'POST', body: JSON.stringify({ user_id: userId }),
  });
}

export function revokePlatformAdmin(userId: string) {
  return apiRequest<Record<string, never>>(`/v1/admin/platform-admins/${encodeURIComponent(userId)}`, {
    method: 'DELETE',
  });
}
