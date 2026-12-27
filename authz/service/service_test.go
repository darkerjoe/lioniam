// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Authz service use case tests with in-memory fakes
// +----------------------------------------------------------------------
package service

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	applicationdomain "github.com/darkerjoe/lioniam/application/domain"
	auditdomain "github.com/darkerjoe/lioniam/audit/domain"
	"github.com/darkerjoe/lioniam/authz/domain"
	identitydomain "github.com/darkerjoe/lioniam/identity/domain"
	"github.com/darkerjoe/lioniam/platform/clock"
)

const (
	authzSvcTenant = "019b0000-0000-7000-8000-000000000201"
	authzSvcUser   = "019b0000-0000-7000-8000-000000000202"
	authzSvcActor  = "019b0000-0000-7000-8000-000000000203"
	authzSvcRole   = "019b0000-0000-7000-8000-000000000204"
	authzSvcPerm   = "019b0000-0000-7000-8000-000000000205"
	authzSvcApp    = "019b0000-0000-7000-8000-000000000206"
	authzSvcGrant  = "019b0000-0000-7000-8000-000000000207"
	authzSvcInvite = "019b0000-0000-7000-8000-000000000208"
)

var authzSvcNow = time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)

type fakeAuthzRoles struct {
	roles            map[string]domain.Role
	bindings         map[string]domain.RoleBinding
	assignments      []string
	boundInvitations []string
	conflictRoleIDs  map[string]bool
	deleteBindingErr error
	listBindingsErr  error
	validateErr      error
}

func newFakeAuthzRoles() *fakeAuthzRoles {
	return &fakeAuthzRoles{roles: map[string]domain.Role{}, bindings: map[string]domain.RoleBinding{}}
}

func (r *fakeAuthzRoles) ProvisionTenantAdmin(_ context.Context, tenantID, roleID string, _ time.Time) error {
	r.roles[roleID] = domain.Role{ID: roleID, TenantID: tenantID, Code: "tenant_admin", IsSystem: true}
	return nil
}

func (r *fakeAuthzRoles) ProvisionTenantMember(_ context.Context, tenantID, roleID string, _ time.Time) error {
	r.roles[roleID] = domain.Role{ID: roleID, TenantID: tenantID, Code: "member", IsSystem: true}
	return nil
}

func (r *fakeAuthzRoles) AssignRoleByCode(_ context.Context, tenantID, userID, code, _ string, _ time.Time) error {
	r.assignments = append(r.assignments, tenantID+":"+userID+":"+code)
	return nil
}

func (r *fakeAuthzRoles) FindByTenantCode(_ context.Context, tenantID, code string) (domain.Role, error) {
	for _, role := range r.roles {
		if role.TenantID == tenantID && role.Code == code {
			return role, nil
		}
	}
	return domain.Role{}, domain.ErrNotFound
}

func (r *fakeAuthzRoles) ValidateTenantRoles(_ context.Context, tenantID string, roleIDs []string) error {
	if r.validateErr != nil {
		return r.validateErr
	}
	for _, id := range roleIDs {
		role, ok := r.roles[id]
		if !ok || role.TenantID != tenantID {
			return domain.ErrNotFound
		}
	}
	return nil
}

func (r *fakeAuthzRoles) BindInvitationRoles(_ context.Context, invitationID, tenantID, userID, _ string, _ time.Time) error {
	r.boundInvitations = append(r.boundInvitations, invitationID+":"+tenantID+":"+userID)
	return nil
}

func (r *fakeAuthzRoles) ListRoles(_ context.Context, tenantID string, _, _ int) ([]domain.Role, int64, error) {
	var result []domain.Role
	for _, role := range r.roles {
		if role.TenantID == tenantID {
			result = append(result, role)
		}
	}
	return result, int64(len(result)), nil
}

func (r *fakeAuthzRoles) FindRoleByID(_ context.Context, tenantID, roleID string) (domain.Role, error) {
	role, ok := r.roles[roleID]
	if !ok || role.TenantID != tenantID {
		return domain.Role{}, domain.ErrNotFound
	}
	return role, nil
}

func (r *fakeAuthzRoles) CreateRole(_ context.Context, role domain.Role, permissionIDs []string, _ time.Time) error {
	role.PermissionIDs = append([]string{}, permissionIDs...)
	r.roles[role.ID] = role
	return nil
}

func (r *fakeAuthzRoles) UpdateRole(_ context.Context, role domain.Role, _ time.Time) error {
	r.roles[role.ID] = role
	return nil
}

func (r *fakeAuthzRoles) DeleteRole(_ context.Context, tenantID, roleID string, _ time.Time) error {
	role, ok := r.roles[roleID]
	if !ok || role.TenantID != tenantID {
		return domain.ErrNotFound
	}
	delete(r.roles, roleID)
	return nil
}

func (r *fakeAuthzRoles) SetRolePermissions(_ context.Context, tenantID, roleID string, permissionIDs []string, _ time.Time) error {
	role, ok := r.roles[roleID]
	if !ok || role.TenantID != tenantID {
		return domain.ErrNotFound
	}
	role.PermissionIDs = append([]string{}, permissionIDs...)
	r.roles[roleID] = role
	return nil
}

func (r *fakeAuthzRoles) ListBindings(_ context.Context, tenantID, subjectID, roleID string, _, _ int) ([]domain.RoleBinding, int64, error) {
	if r.listBindingsErr != nil {
		return nil, 0, r.listBindingsErr
	}
	var result []domain.RoleBinding
	for _, binding := range r.bindings {
		if binding.TenantID == tenantID && (subjectID == "" || binding.SubjectID == subjectID) && (roleID == "" || binding.RoleID == roleID) {
			result = append(result, binding)
		}
	}
	return result, int64(len(result)), nil
}

func (r *fakeAuthzRoles) CreateBinding(_ context.Context, binding domain.RoleBinding) error {
	if r.conflictRoleIDs[binding.RoleID] {
		return domain.ErrConflict
	}
	for _, existing := range r.bindings {
		if existing.TenantID == binding.TenantID && existing.SubjectID == binding.SubjectID && existing.RoleID == binding.RoleID {
			return domain.ErrConflict
		}
	}
	r.bindings[binding.ID] = binding
	return nil
}

func (r *fakeAuthzRoles) DeleteBinding(_ context.Context, tenantID, bindingID string, _ time.Time) error {
	if r.deleteBindingErr != nil {
		return r.deleteBindingErr
	}
	binding, ok := r.bindings[bindingID]
	if !ok || binding.TenantID != tenantID {
		return domain.ErrNotFound
	}
	delete(r.bindings, bindingID)
	return nil
}

type fakeAuthzAccess struct {
	tenants         map[string]bool
	userTenants     map[string][]string
	homeTenants     map[string]string
	adminAccess     []domain.TenantAccess
	rolePermission  map[string]bool
	resourceGrant   bool
	revision        string
	grants          []domain.ResourceGrant
	revisionCalls   int
	incrementAll    int
	lastGrantFilter domain.GrantFilter
	listGrantsErr   error
	findGrantErr    error
}

func newFakeAuthzAccess() *fakeAuthzAccess {
	return &fakeAuthzAccess{
		tenants: map[string]bool{}, userTenants: map[string][]string{},
		homeTenants: map[string]string{}, rolePermission: map[string]bool{},
	}
}

func (a *fakeAuthzAccess) ListActiveTenants(_ context.Context, userID string) ([]string, string, error) {
	return a.userTenants[userID], a.homeTenants[userID], nil
}

func (a *fakeAuthzAccess) ListAdminAccess(_ context.Context, _ string, _ bool) ([]domain.TenantAccess, error) {
	return a.adminAccess, nil
}

func (a *fakeAuthzAccess) TenantActive(_ context.Context, tenantID string) (bool, error) {
	return a.tenants[tenantID], nil
}

func (a *fakeAuthzAccess) HasRolePermission(_ context.Context, tenantID, userID, permissionKey string) (bool, error) {
	return a.rolePermission[tenantID+":"+userID+":"+permissionKey], nil
}

func (a *fakeAuthzAccess) HasResourceGrant(_ context.Context, _, _, _, _, _ string, _ time.Time) (bool, error) {
	return a.resourceGrant, nil
}

func (a *fakeAuthzAccess) GetRevision(_ context.Context, _ string) (string, error) {
	return a.revision, nil
}

func (a *fakeAuthzAccess) IncrementRevision(_ context.Context, _ string, _ time.Time) error {
	a.revisionCalls++
	return nil
}

func (a *fakeAuthzAccess) IncrementAllRevisions(_ context.Context, _ time.Time) error {
	a.incrementAll++
	return nil
}

func (a *fakeAuthzAccess) CreateGrant(_ context.Context, grant domain.ResourceGrant) error {
	a.grants = append(a.grants, grant)
	return nil
}

func (a *fakeAuthzAccess) FindGrantByID(_ context.Context, grantID string) (domain.ResourceGrant, error) {
	if a.findGrantErr != nil {
		return domain.ResourceGrant{}, a.findGrantErr
	}
	for _, grant := range a.grants {
		if grant.ID == grantID {
			return grant, nil
		}
	}
	return domain.ResourceGrant{}, domain.ErrGrantNotFound
}

func (a *fakeAuthzAccess) DeleteGrant(_ context.Context, grantID string) error {
	for index, grant := range a.grants {
		if grant.ID == grantID {
			a.grants = append(a.grants[:index], a.grants[index+1:]...)
			return nil
		}
	}
	return domain.ErrGrantNotFound
}

func (a *fakeAuthzAccess) ListGrants(_ context.Context, filter domain.GrantFilter) ([]domain.ResourceGrant, error) {
	a.lastGrantFilter = filter
	if a.listGrantsErr != nil {
		return nil, a.listGrantsErr
	}
	var result []domain.ResourceGrant
	for _, grant := range a.grants {
		if filter.TenantID == "" || grant.TenantID == filter.TenantID {
			result = append(result, grant)
		}
	}
	return result, nil
}

func (a *fakeAuthzAccess) CountGrants(_ context.Context, filter domain.GrantFilter) (int64, error) {
	var count int64
	for _, grant := range a.grants {
		if filter.TenantID == "" || grant.TenantID == filter.TenantID {
			count++
		}
	}
	return count, nil
}

type fakeAuthzAdmins struct {
	admins   map[string]bool
	list     []domain.PlatformAdmin
	count    int64
	grantErr error
}

func (a *fakeAuthzAdmins) IsPlatformAdmin(_ context.Context, userID string) (bool, error) {
	return a.admins[userID], nil
}

func (a *fakeAuthzAdmins) Grant(_ context.Context, userID, _ string) error {
	if a.grantErr != nil {
		return a.grantErr
	}
	a.admins[userID] = true
	return nil
}

func (a *fakeAuthzAdmins) Revoke(_ context.Context, userID string) error {
	delete(a.admins, userID)
	return nil
}

func (a *fakeAuthzAdmins) List(context.Context, int, int) ([]domain.PlatformAdmin, int64, error) {
	return a.list, a.count, nil
}

func (a *fakeAuthzAdmins) Count(context.Context) (int64, error) {
	return a.count, nil
}

type fakeAuthzCatalog struct {
	permissions []applicationdomain.Permission
}

func (c *fakeAuthzCatalog) FindPermission(_ context.Context, permissionKey string) (applicationdomain.Permission, error) {
	for _, permission := range c.permissions {
		if permission.PermissionKey == permissionKey {
			return permission, nil
		}
	}
	return applicationdomain.Permission{}, applicationdomain.ErrNotFound
}

func (c *fakeAuthzCatalog) FindResourceType(context.Context, string, string) (applicationdomain.ResourceType, error) {
	return applicationdomain.ResourceType{}, applicationdomain.ErrNotFound
}

func (c *fakeAuthzCatalog) FindPermissionsByIDs(_ context.Context, ids []string) ([]applicationdomain.Permission, error) {
	wanted := map[string]bool{}
	for _, id := range ids {
		wanted[id] = true
	}
	var result []applicationdomain.Permission
	for _, permission := range c.permissions {
		if wanted[permission.ID] {
			result = append(result, permission)
		}
	}
	return result, nil
}

func (c *fakeAuthzCatalog) ListAllPermissions(context.Context) ([]applicationdomain.Permission, error) {
	return c.permissions, nil
}

type fakeAuthzUsers struct {
	users map[string]identitydomain.User
}

func (u *fakeAuthzUsers) FindByID(ctx context.Context, id string) (identitydomain.User, error) {
	user, ok := u.users[id]
	if !ok {
		return identitydomain.User{}, identitydomain.ErrNotFound
	}
	return user, nil
}

type fakeAuthzAudit struct {
	events []auditdomain.AuditEvent
	err    error
}

func (a *fakeAuthzAudit) Record(_ context.Context, event auditdomain.AuditEvent) error {
	if a.err != nil {
		return a.err
	}
	a.events = append(a.events, event)
	return nil
}

type fakeAuthzTx struct {
	calls int
	err   error
}

func (t *fakeAuthzTx) WithTx(ctx context.Context, fn func(context.Context) error) error {
	t.calls++
	if t.err != nil {
		return t.err
	}
	return fn(ctx)
}

type authzSvcFixture struct {
	svc     *Service
	roles   *fakeAuthzRoles
	access  *fakeAuthzAccess
	admins  *fakeAuthzAdmins
	catalog *fakeAuthzCatalog
	users   *fakeAuthzUsers
	audit   *fakeAuthzAudit
	tx      *fakeAuthzTx
}

func authzSvcTestUser(t *testing.T, id string, status identitydomain.UserStatus) identitydomain.User {
	t.Helper()
	user, err := identitydomain.NewUser(identitydomain.NewUserParams{
		ID: id, Email: id + "@example.com", DisplayName: "Authz User", Status: status,
		CreatedAt: authzSvcNow, UpdatedAt: authzSvcNow,
	})
	if err != nil {
		t.Fatalf("new user %s: %v", id, err)
	}
	return user
}

func newAuthzSvcFixture(t *testing.T) *authzSvcFixture {
	t.Helper()
	users := &fakeAuthzUsers{users: map[string]identitydomain.User{
		authzSvcUser:  authzSvcTestUser(t, authzSvcUser, identitydomain.UserActive),
		authzSvcActor: authzSvcTestUser(t, authzSvcActor, identitydomain.UserActive),
	}}
	admins := &fakeAuthzAdmins{admins: map[string]bool{authzSvcActor: true}, count: 2}
	access := newFakeAuthzAccess()
	access.tenants[authzSvcTenant] = true
	access.userTenants[authzSvcUser] = []string{authzSvcTenant}
	access.homeTenants[authzSvcUser] = authzSvcTenant
	access.revision = "rev-1"
	catalog := &fakeAuthzCatalog{permissions: []applicationdomain.Permission{{
		ID: authzSvcPerm, AppID: authzSvcApp, PermissionKey: "client-app.workflow.read",
		ResourceType: "client-app.workflow", Action: "read",
	}}}
	roles := newFakeAuthzRoles()
	tx := &fakeAuthzTx{}
	audit := &fakeAuthzAudit{}
	svc, err := NewWithOptions(AccessOptions{
		Roles: roles, Access: access, Users: users, PlatformAdmins: admins,
		Catalog: catalog, Audit: audit, Tx: tx, Clock: clock.Fixed{At: authzSvcNow},
	})
	if err != nil {
		t.Fatalf("new authz service: %v", err)
	}
	return &authzSvcFixture{svc: svc, roles: roles, access: access, admins: admins, catalog: catalog, users: users, audit: audit, tx: tx}
}

func TestNewAuthzServiceRequiresDependencies(t *testing.T) {
	if _, err := New(nil); err == nil {
		t.Fatal("New(nil) must fail")
	}
	if _, err := New(newFakeAuthzRoles()); err != nil {
		t.Fatalf("New: %v", err)
	}
	fixture := newAuthzSvcFixture(t)
	base := AccessOptions{
		Roles: fixture.roles, Access: fixture.access, Users: fixture.users,
		PlatformAdmins: fixture.admins, Catalog: fixture.catalog, Audit: fixture.audit, Tx: fixture.tx,
	}
	for name, mutate := range map[string]func(*AccessOptions){
		"roles":   func(o *AccessOptions) { o.Roles = nil },
		"access":  func(o *AccessOptions) { o.Access = nil },
		"users":   func(o *AccessOptions) { o.Users = nil },
		"admins":  func(o *AccessOptions) { o.PlatformAdmins = nil },
		"catalog": func(o *AccessOptions) { o.Catalog = nil },
	} {
		opts := base
		mutate(&opts)
		if _, err := NewWithOptions(opts); err == nil {
			t.Fatalf("NewWithOptions without %s must fail", name)
		}
	}
	if _, err := NewWithOptions(base); err != nil {
		t.Fatalf("NewWithOptions: %v", err)
	}
}

func TestAuthzTenantRoleProvisioningWrappers(t *testing.T) {
	fixture := newAuthzSvcFixture(t)
	ctx := context.Background()
	if err := fixture.svc.ProvisionTenant(ctx, authzSvcTenant, authzSvcNow); err != nil {
		t.Fatalf("ProvisionTenant: %v", err)
	}
	if len(fixture.roles.roles) != 2 {
		t.Fatalf("provisioned roles = %d, want 2", len(fixture.roles.roles))
	}
	if err := fixture.svc.AssignMemberRole(ctx, authzSvcTenant, authzSvcUser, authzSvcActor, authzSvcNow); err != nil {
		t.Fatalf("AssignMemberRole: %v", err)
	}
	if len(fixture.roles.assignments) != 1 || !strings.HasSuffix(fixture.roles.assignments[0], ":member") {
		t.Fatalf("assignments = %+v", fixture.roles.assignments)
	}
	if err := fixture.svc.AssignRoleByCode(ctx, authzSvcTenant, authzSvcUser, "tenant_admin", authzSvcActor); err != nil {
		t.Fatalf("AssignRoleByCode: %v", err)
	}
	if err := fixture.svc.ValidateTenantRoles(ctx, authzSvcTenant, nil); err != nil {
		t.Fatalf("ValidateTenantRoles: %v", err)
	}
	if err := fixture.svc.BindInvitationRoles(ctx, authzSvcInvite, authzSvcTenant, authzSvcUser, authzSvcActor, authzSvcNow); err != nil {
		t.Fatalf("BindInvitationRoles: %v", err)
	}
	if len(fixture.roles.boundInvitations) != 1 {
		t.Fatalf("bound invitations = %+v", fixture.roles.boundInvitations)
	}
	if role, err := fixture.svc.FindRoleByCode(ctx, authzSvcTenant, "member"); err != nil || role.Code != "member" {
		t.Fatalf("FindRoleByCode = %+v, %v", role, err)
	}
	if _, err := fixture.svc.FindRoleByCode(ctx, authzSvcTenant, "missing"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("missing role err = %v, want not found", err)
	}
}

func TestResolvePrincipal(t *testing.T) {
	fixture := newAuthzSvcFixture(t)
	ctx := context.Background()
	principal, err := fixture.svc.ResolvePrincipal(ctx, authzSvcUser, "")
	if err != nil {
		t.Fatalf("ResolvePrincipal: %v", err)
	}
	if principal.UserID != authzSvcUser || principal.TenantIDs[0] != authzSvcTenant || principal.HomeTenantID != authzSvcTenant || principal.PlatformAdmin {
		t.Fatalf("principal = %+v", principal)
	}
	if _, err := fixture.svc.ResolvePrincipal(ctx, authzSvcUser, authzSvcTenant); err != nil {
		t.Fatalf("ResolvePrincipal with tenant: %v", err)
	}
	if _, err := fixture.svc.ResolvePrincipal(ctx, authzSvcUser, "not-a-uuid"); !errors.Is(err, domain.ErrTenantForbidden) {
		t.Fatalf("invalid tenant err = %v, want ErrTenantForbidden", err)
	}
	otherTenant := "019b0000-0000-7000-8000-000000000299"
	fixture.access.tenants[otherTenant] = true
	if _, err := fixture.svc.ResolvePrincipal(ctx, authzSvcUser, otherTenant); !errors.Is(err, domain.ErrTenantForbidden) {
		t.Fatalf("forbidden tenant err = %v, want ErrTenantForbidden", err)
	}
	fixture.access.tenants[otherTenant] = false
	if _, err := fixture.svc.ResolvePrincipal(ctx, authzSvcUser, otherTenant); !errors.Is(err, domain.ErrTenantUnavailable) {
		t.Fatalf("inactive tenant err = %v, want ErrTenantUnavailable", err)
	}
	fixture.admins.admins[authzSvcUser] = true
	fixture.access.tenants[otherTenant] = true
	if _, err := fixture.svc.ResolvePrincipal(ctx, authzSvcUser, otherTenant); err != nil {
		t.Fatalf("platform admin tenant override: %v", err)
	}
	fixture.users.users[authzSvcUser] = authzSvcTestUser(t, authzSvcUser, identitydomain.UserDisabled)
	if _, err := fixture.svc.ResolvePrincipal(ctx, authzSvcUser, ""); !errors.Is(err, domain.ErrUserInactive) {
		t.Fatalf("inactive user err = %v, want ErrUserInactive", err)
	}
	slim := &Service{}
	if _, err := slim.ResolvePrincipal(ctx, authzSvcUser, ""); err == nil {
		t.Fatal("unconfigured service must reject principal resolution")
	}
}

func TestAuthorizeDecisionPaths(t *testing.T) {
	ctx := context.Background()
	request := AuthorizeRequest{
		TenantID: authzSvcTenant, ResourceType: "client-app.workflow",
		ResourceID: "workflow-1", Action: "client-app.workflow.read",
	}
	t.Run("invalid request", func(t *testing.T) {
		fixture := newAuthzSvcFixture(t)
		decision, err := fixture.svc.Authorize(ctx, authzSvcUser, AuthorizeRequest{})
		if err != nil || decision.Allow || decision.Reason != "invalid_request" {
			t.Fatalf("decision = %+v, err = %v", decision, err)
		}
		if len(fixture.audit.events) != 1 || fixture.audit.events[0].Action != "authz.authorize" {
			t.Fatalf("audit events = %+v", fixture.audit.events)
		}
	})
	t.Run("invalid tenant id", func(t *testing.T) {
		fixture := newAuthzSvcFixture(t)
		request := request
		request.TenantID = "not-a-uuid"
		decision, err := fixture.svc.Authorize(ctx, authzSvcUser, request)
		if err != nil || decision.Reason != "tenant_mismatch" {
			t.Fatalf("decision = %+v, err = %v", decision, err)
		}
	})
	t.Run("tenant mismatch", func(t *testing.T) {
		fixture := newAuthzSvcFixture(t)
		fixture.access.tenants[authzSvcTenant] = false
		decision, err := fixture.svc.Authorize(ctx, authzSvcUser, request)
		if err != nil || decision.Reason != "tenant_mismatch" || decision.PolicyVersion == "" {
			t.Fatalf("decision = %+v, err = %v", decision, err)
		}
	})
	t.Run("unknown permission", func(t *testing.T) {
		fixture := newAuthzSvcFixture(t)
		request := request
		request.Action = "client-app.workflow.unknown"
		decision, err := fixture.svc.Authorize(ctx, authzSvcUser, request)
		if err != nil || decision.Reason != "unknown_permission" {
			t.Fatalf("decision = %+v, err = %v", decision, err)
		}
	})
	t.Run("resource type mismatch", func(t *testing.T) {
		fixture := newAuthzSvcFixture(t)
		request := request
		request.ResourceType = "other.type"
		decision, err := fixture.svc.Authorize(ctx, authzSvcUser, request)
		if err != nil || decision.Reason != "resource_type_mismatch" {
			t.Fatalf("decision = %+v, err = %v", decision, err)
		}
	})
	t.Run("platform admin", func(t *testing.T) {
		fixture := newAuthzSvcFixture(t)
		fixture.admins.admins[authzSvcUser] = true
		decision, err := fixture.svc.Authorize(ctx, authzSvcUser, request)
		if err != nil || !decision.Allow || decision.Reason != "platform_admin" || decision.Fields == nil {
			t.Fatalf("decision = %+v, err = %v", decision, err)
		}
	})
	t.Run("role permission", func(t *testing.T) {
		fixture := newAuthzSvcFixture(t)
		fixture.access.rolePermission[authzSvcTenant+":"+authzSvcUser+":"+request.Action] = true
		decision, err := fixture.svc.Authorize(ctx, authzSvcUser, request)
		if err != nil || !decision.Allow || decision.Reason != "role_permission" {
			t.Fatalf("decision = %+v, err = %v", decision, err)
		}
	})
	t.Run("resource grant", func(t *testing.T) {
		fixture := newAuthzSvcFixture(t)
		fixture.access.resourceGrant = true
		decision, err := fixture.svc.Authorize(ctx, authzSvcUser, request)
		if err != nil || !decision.Allow || decision.Reason != "resource_grant" {
			t.Fatalf("decision = %+v, err = %v", decision, err)
		}
	})
	t.Run("no matching policy", func(t *testing.T) {
		fixture := newAuthzSvcFixture(t)
		decision, err := fixture.svc.Authorize(ctx, authzSvcUser, request)
		if err != nil || decision.Allow || decision.Reason != "no_matching_policy" {
			t.Fatalf("decision = %+v, err = %v", decision, err)
		}
	})
	t.Run("inactive user", func(t *testing.T) {
		fixture := newAuthzSvcFixture(t)
		fixture.users.users[authzSvcUser] = authzSvcTestUser(t, authzSvcUser, identitydomain.UserDisabled)
		if _, err := fixture.svc.Authorize(ctx, authzSvcUser, request); !errors.Is(err, domain.ErrUserInactive) {
			t.Fatalf("err = %v, want ErrUserInactive", err)
		}
	})
	t.Run("audit failure rolls back decision", func(t *testing.T) {
		fixture := newAuthzSvcFixture(t)
		fixture.audit.err = errors.New("audit down")
		if _, err := fixture.svc.Authorize(ctx, authzSvcUser, request); err == nil || !strings.Contains(err.Error(), "audit down") {
			t.Fatalf("err = %v, want audit failure", err)
		}
	})
	t.Run("dependencies missing", func(t *testing.T) {
		if _, err := (&Service{opts: AccessOptions{}}).Authorize(ctx, authzSvcUser, request); err == nil {
			t.Fatal("unconfigured service must reject authorization")
		}
	})
}

func TestAuthorizeBatchLimits(t *testing.T) {
	fixture := newAuthzSvcFixture(t)
	ctx := context.Background()
	if decisions, err := fixture.svc.AuthorizeBatch(ctx, authzSvcUser, nil); err != nil || len(decisions) != 0 {
		t.Fatalf("empty batch decisions=%d err=%v", len(decisions), err)
	}
	requests := make([]AuthorizeRequest, 101)
	for i := range requests {
		requests[i] = AuthorizeRequest{TenantID: authzSvcTenant, ResourceType: "client-app.workflow", Action: "client-app.workflow.read"}
	}
	if _, err := fixture.svc.AuthorizeBatch(ctx, authzSvcUser, requests); err == nil {
		t.Fatal("batch over 100 requests must be rejected")
	}
	if _, err := (&Service{opts: AccessOptions{}}).AuthorizeBatch(ctx, authzSvcUser, requests[:1]); err == nil {
		t.Fatal("unconfigured service must reject batch authorization")
	}
}

func TestRevision(t *testing.T) {
	fixture := newAuthzSvcFixture(t)
	fixture.access.revision = "rev-7"
	ctx := context.Background()
	if revision, err := fixture.svc.Revision(ctx, authzSvcTenant); err != nil || revision != "rev-7" {
		t.Fatalf("Revision = %q, %v", revision, err)
	}
	if _, err := fixture.svc.Revision(ctx, "not-a-uuid"); !errors.Is(err, domain.ErrTenantUnavailable) {
		t.Fatalf("invalid tenant err = %v", err)
	}
	fixture.access.tenants[authzSvcTenant] = false
	if _, err := fixture.svc.Revision(ctx, authzSvcTenant); !errors.Is(err, domain.ErrTenantUnavailable) {
		t.Fatalf("inactive tenant err = %v", err)
	}
	if _, err := (&Service{}).Revision(ctx, authzSvcTenant); err == nil {
		t.Fatal("unconfigured service must reject revision lookup")
	}
}

func authzSvcTestGrant() domain.ResourceGrant {
	return domain.ResourceGrant{
		ID: authzSvcGrant, TenantID: authzSvcTenant, ResourceType: "client-app.workflow",
		ResourceID: "workflow-1", SubjectType: "user", SubjectID: authzSvcUser,
		PermissionKey: "client-app.workflow.read", GrantedByUserID: authzSvcActor, CreatedAt: authzSvcNow,
	}
}

func TestCreateGrantValidation(t *testing.T) {
	ctx := context.Background()
	base := GrantInput{
		TenantID: authzSvcTenant, ResourceType: "client-app.workflow", ResourceID: "workflow-1",
		SubjectType: "user", SubjectID: authzSvcUser, PermissionKey: "client-app.workflow.read",
		ActingUserID: authzSvcActor,
	}
	tests := []struct {
		name   string
		mutate func(*GrantInput)
	}{
		{"invalid service app", func(g *GrantInput) { /* handled by separate argument */ }},
		{"bad subject type", func(g *GrantInput) { g.SubjectType = "service" }},
		{"bad subject id", func(g *GrantInput) { g.SubjectID = "not-a-uuid" }},
		{"bad tenant id", func(g *GrantInput) { g.TenantID = "not-a-uuid" }},
		{"unknown permission", func(g *GrantInput) { g.PermissionKey = "client-app.workflow.unknown" }},
		{"resource type mismatch", func(g *GrantInput) { g.ResourceType = "other.type" }},
		{"inactive tenant", func(g *GrantInput) { g.TenantID = "019b0000-0000-7000-8000-000000000299" }},
		{"inactive subject", func(g *GrantInput) { g.SubjectID = "019b0000-0000-7000-8000-000000000298" }},
		{"expired grant", func(g *GrantInput) { expired := authzSvcNow.Add(-time.Hour); g.ExpiresAt = &expired }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newAuthzSvcFixture(t)
			input := base
			test.mutate(&input)
			serviceAppID := authzSvcApp
			if test.name == "invalid service app" {
				serviceAppID = "not-a-uuid"
			}
			if _, err := fixture.svc.CreateGrant(ctx, serviceAppID, input); err == nil {
				t.Fatal("invalid grant input must be rejected")
			}
			if len(fixture.access.grants) != 0 {
				t.Fatalf("invalid grant was persisted: %+v", fixture.access.grants)
			}
		})
	}
	if _, err := (&Service{}).CreateGrant(ctx, authzSvcApp, base); err == nil {
		t.Fatal("unconfigured service must reject grant creation")
	}
}

func TestCreateEncryptedGrantSuccess(t *testing.T) {
	fixture := newAuthzSvcFixture(t)
	expires := authzSvcNow.Add(time.Hour)
	grant, err := fixture.svc.CreateGrant(context.Background(), authzSvcApp, GrantInput{
		TenantID: authzSvcTenant, ResourceType: "client-app.workflow", ResourceID: "workflow-1",
		SubjectType: "", SubjectID: authzSvcUser, PermissionKey: "client-app.workflow.read",
		ExpiresAt: &expires, ActingUserID: authzSvcActor,
	})
	if err != nil {
		t.Fatalf("CreateGrant: %v", err)
	}
	if grant.ID == "" || grant.SubjectType != "user" || len(fixture.access.grants) != 1 {
		t.Fatalf("grant = %+v stored=%+v", grant, fixture.access.grants)
	}
	if fixture.access.revisionCalls != 1 || fixture.tx.calls != 1 {
		t.Fatalf("revision calls=%d tx calls=%d", fixture.access.revisionCalls, fixture.tx.calls)
	}
	if len(fixture.audit.events) != 1 || fixture.audit.events[0].Action != "grant.created" {
		t.Fatalf("audit events = %+v", fixture.audit.events)
	}
}

func TestDeleteGrant(t *testing.T) {
	ctx := context.Background()
	fixture := newAuthzSvcFixture(t)
	grant := authzSvcTestGrant()
	fixture.access.grants = []domain.ResourceGrant{grant}
	for _, args := range [][2]string{
		{"not-a-uuid", grant.ID}, {authzSvcApp, "not-a-uuid"},
	} {
		if err := fixture.svc.DeleteGrant(ctx, args[0], args[1]); !errors.Is(err, domain.ErrGrantNotFound) {
			t.Fatalf("invalid id err = %v, want ErrGrantNotFound", err)
		}
	}
	if err := fixture.svc.DeleteGrant(ctx, authzSvcApp, authzSvcGrant); err != nil {
		t.Fatalf("DeleteGrant: %v", err)
	}
	if len(fixture.access.grants) != 0 {
		t.Fatalf("grants = %+v", fixture.access.grants)
	}
	if len(fixture.audit.events) != 1 || fixture.audit.events[0].Action != "grant.deleted" {
		t.Fatalf("audit events = %+v", fixture.audit.events)
	}
	// A permission belonging to another application must not be deleted through this app.
	fixture.catalog.permissions[0].AppID = "019b0000-0000-7000-8000-000000000297"
	fixture.access.grants = []domain.ResourceGrant{grant}
	if err := fixture.svc.DeleteGrant(ctx, authzSvcApp, grant.ID); !errors.Is(err, domain.ErrGrantNotFound) {
		t.Fatalf("foreign permission err = %v, want ErrGrantNotFound", err)
	}
	fixture.access.grants = nil
	if err := fixture.svc.DeleteGrant(ctx, authzSvcApp, grant.ID); !errors.Is(err, domain.ErrGrantNotFound) {
		t.Fatalf("missing grant err = %v, want ErrGrantNotFound", err)
	}
}

func TestListGrants(t *testing.T) {
	ctx := context.Background()
	fixture := newAuthzSvcFixture(t)
	fixture.access.grants = []domain.ResourceGrant{authzSvcTestGrant()}
	grants, err := fixture.svc.ListGrants(ctx, authzSvcApp, domain.GrantFilter{TenantID: authzSvcTenant})
	if err != nil || len(grants) != 1 {
		t.Fatalf("ListGrants = %+v, %v", grants, err)
	}
	if fixture.access.lastGrantFilter.AppID != authzSvcApp {
		t.Fatalf("filter = %+v", fixture.access.lastGrantFilter)
	}
	if _, err := fixture.svc.ListGrants(ctx, "not-a-uuid", domain.GrantFilter{TenantID: authzSvcTenant}); !errors.Is(err, domain.ErrPermissionNotFound) {
		t.Fatalf("invalid app err = %v", err)
	}
	if _, err := fixture.svc.ListGrants(ctx, authzSvcApp, domain.GrantFilter{}); err == nil {
		t.Fatal("missing tenant must be rejected")
	}
	if _, err := fixture.svc.ListGrants(ctx, authzSvcApp, domain.GrantFilter{TenantID: "not-a-uuid"}); !errors.Is(err, domain.ErrTenantUnavailable) {
		t.Fatalf("invalid tenant err = %v", err)
	}
	if _, err := fixture.svc.ListGrants(ctx, authzSvcApp, domain.GrantFilter{TenantID: "019b0000-0000-7000-8000-000000000299"}); !errors.Is(err, domain.ErrTenantUnavailable) {
		t.Fatalf("inactive tenant err = %v", err)
	}
	if _, err := (&Service{}).ListGrants(ctx, authzSvcApp, domain.GrantFilter{TenantID: authzSvcTenant}); err == nil {
		t.Fatal("unconfigured service must reject grant listing")
	}
}

func TestCheckPlatformAdminAndTenantPermission(t *testing.T) {
	ctx := context.Background()
	fixture := newAuthzSvcFixture(t)
	if err := fixture.svc.CheckPlatformAdmin(ctx, authzSvcActor); err != nil {
		t.Fatalf("CheckPlatformAdmin: %v", err)
	}
	if err := fixture.svc.CheckPlatformAdmin(ctx, authzSvcUser); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("non admin err = %v, want ErrForbidden", err)
	}
	fixture.users.users[authzSvcActor] = authzSvcTestUser(t, authzSvcActor, identitydomain.UserDisabled)
	if err := fixture.svc.CheckPlatformAdmin(ctx, authzSvcActor); !errors.Is(err, domain.ErrUserInactive) {
		t.Fatalf("inactive admin err = %v", err)
	}
	if err := (&Service{}).CheckPlatformAdmin(ctx, authzSvcActor); err == nil {
		t.Fatal("unconfigured service must reject platform admin check")
	}

	fixture = newAuthzSvcFixture(t)
	if err := fixture.svc.CheckTenantPermission(ctx, authzSvcActor, authzSvcTenant, "iam.role.manage"); err != nil {
		t.Fatalf("platform admin tenant permission: %v", err)
	}
	if err := fixture.svc.CheckTenantPermission(ctx, authzSvcActor, "not-a-uuid", "iam.role.manage"); !errors.Is(err, domain.ErrTenantUnavailable) {
		t.Fatalf("invalid tenant err = %v", err)
	}
	fixture.admins.admins[authzSvcActor] = false
	if err := fixture.svc.CheckTenantPermission(ctx, authzSvcActor, authzSvcTenant, "iam.role.manage"); !errors.Is(err, domain.ErrTenantForbidden) {
		t.Fatalf("non-member err = %v, want ErrTenantForbidden", err)
	}
	fixture.access.userTenants[authzSvcActor] = []string{authzSvcTenant}
	if err := fixture.svc.CheckTenantPermission(ctx, authzSvcActor, authzSvcTenant, "iam.role.manage"); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("member without permission err = %v, want ErrForbidden", err)
	}
	fixture.access.rolePermission[authzSvcTenant+":"+authzSvcActor+":iam.role.manage"] = true
	if err := fixture.svc.CheckTenantPermission(ctx, authzSvcActor, authzSvcTenant, "iam.role.manage"); err != nil {
		t.Fatalf("member with permission: %v", err)
	}
	fixture.access.tenants[authzSvcTenant] = false
	if err := fixture.svc.CheckTenantPermission(ctx, authzSvcActor, authzSvcTenant, "iam.role.manage"); !errors.Is(err, domain.ErrTenantUnavailable) {
		t.Fatalf("inactive tenant err = %v", err)
	}
	if err := (&Service{}).CheckTenantPermission(ctx, authzSvcActor, authzSvcTenant, "iam.role.manage"); err == nil {
		t.Fatal("unconfigured service must reject tenant permission check")
	}
}

func TestAdminContext(t *testing.T) {
	ctx := context.Background()
	fixture := newAuthzSvcFixture(t)
	fixture.access.adminAccess = []domain.TenantAccess{{TenantID: authzSvcTenant, Name: "Tenant", Permissions: []string{"iam.role.manage"}}}
	admin, err := fixture.svc.AdminContext(ctx, authzSvcActor)
	if err != nil || !admin.PlatformAdmin || len(admin.Tenants) != 1 || admin.Tenants[0].TenantID != authzSvcTenant {
		t.Fatalf("AdminContext = %+v, %v", admin, err)
	}
	fixture.admins.admins[authzSvcActor] = false
	admin, err = fixture.svc.AdminContext(ctx, authzSvcActor)
	if err != nil || admin.PlatformAdmin || len(admin.Tenants) != 1 {
		t.Fatalf("AdminContext non-admin = %+v, %v", admin, err)
	}
	fixture.access.adminAccess = []domain.TenantAccess{{TenantID: authzSvcTenant, Name: "Tenant"}}
	if _, err := fixture.svc.AdminContext(ctx, authzSvcActor); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("no tenant permission err = %v, want ErrForbidden", err)
	}
	fixture.users.users[authzSvcActor] = authzSvcTestUser(t, authzSvcActor, identitydomain.UserDisabled)
	if _, err := fixture.svc.AdminContext(ctx, authzSvcActor); !errors.Is(err, domain.ErrUserInactive) {
		t.Fatalf("inactive user err = %v", err)
	}
	if _, err := (&Service{}).AdminContext(ctx, authzSvcActor); err == nil {
		t.Fatal("unconfigured service must reject admin context")
	}
}

func TestListPermissionCatalog(t *testing.T) {
	ctx := context.Background()
	fixture := newAuthzSvcFixture(t)
	fixture.catalog.permissions = append(fixture.catalog.permissions, applicationdomain.Permission{
		ID: "019b0000-0000-7000-8000-000000000210", AppID: "019b0000-0000-7000-8000-000000000211",
		PermissionKey: "other-app.workflow.read", ResourceType: "other-app.workflow", Action: "read",
	})
	permissions, err := fixture.svc.ListPermissionCatalog(ctx, authzSvcActor, "", "")
	if err != nil || len(permissions) != 2 {
		t.Fatalf("platform catalog = %+v, %v", permissions, err)
	}
	permissions, err = fixture.svc.ListPermissionCatalog(ctx, authzSvcActor, "", authzSvcApp)
	if err != nil || len(permissions) != 1 || permissions[0].AppID != authzSvcApp {
		t.Fatalf("filtered catalog = %+v, %v", permissions, err)
	}
	fixture.access.userTenants[authzSvcActor] = []string{authzSvcTenant}
	fixture.access.rolePermission[authzSvcTenant+":"+authzSvcActor+":iam.role.manage"] = true
	fixture.admins.admins[authzSvcActor] = false
	if _, err := fixture.svc.ListPermissionCatalog(ctx, authzSvcActor, authzSvcTenant, ""); err != nil {
		t.Fatalf("tenant catalog: %v", err)
	}
	fixture.access.rolePermission = map[string]bool{}
	if _, err := fixture.svc.ListPermissionCatalog(ctx, authzSvcActor, authzSvcTenant, ""); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("unauthorized tenant catalog err = %v, want ErrForbidden", err)
	}
}

func TestPlatformAdminManagement(t *testing.T) {
	ctx := context.Background()
	fixture := newAuthzSvcFixture(t)
	if _, err := fixture.svc.GrantPlatformAdmin(ctx, authzSvcActor, "not-a-uuid"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("invalid target err = %v", err)
	}
	if _, err := fixture.svc.GrantPlatformAdmin(ctx, authzSvcActor, "019b0000-0000-7000-8000-000000000298"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("unknown target err = %v", err)
	}
	promoted, err := fixture.svc.GrantPlatformAdmin(ctx, authzSvcActor, authzSvcUser)
	if err != nil || promoted.UserID != authzSvcUser || promoted.CreatedAt.IsZero() {
		t.Fatalf("GrantPlatformAdmin = %+v, %v", promoted, err)
	}
	if !fixture.admins.admins[authzSvcUser] || fixture.access.incrementAll != 1 {
		t.Fatalf("admins=%+v increments=%d", fixture.admins.admins, fixture.access.incrementAll)
	}
	again, err := fixture.svc.GrantPlatformAdmin(ctx, authzSvcActor, authzSvcUser)
	if err != nil || !again.CreatedAt.IsZero() {
		t.Fatalf("idempotent grant = %+v, %v", again, err)
	}
	if fixture.access.incrementAll != 1 {
		t.Fatalf("idempotent grant incremented revisions")
	}

	if err := fixture.svc.RevokePlatformAdmin(ctx, authzSvcActor, "not-a-uuid"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("invalid revoke target err = %v", err)
	}
	if err := fixture.svc.RevokePlatformAdmin(ctx, authzSvcActor, authzSvcUser); err != nil {
		t.Fatalf("RevokePlatformAdmin: %v", err)
	}
	if fixture.admins.admins[authzSvcUser] {
		t.Fatal("revoked admin is still present")
	}
	fixture.admins.count = 1
	fixture.admins.admins[authzSvcUser] = true
	if err := fixture.svc.RevokePlatformAdmin(ctx, authzSvcActor, authzSvcUser); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("last admin err = %v, want ErrConflict", err)
	}
	fixture.admins.admins[authzSvcActor] = false
	if _, err := fixture.svc.GrantPlatformAdmin(ctx, authzSvcActor, authzSvcUser); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("non-admin grant err = %v, want ErrForbidden", err)
	}
	if err := fixture.svc.RevokePlatformAdmin(ctx, authzSvcActor, authzSvcUser); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("non-admin revoke err = %v, want ErrForbidden", err)
	}
}

func TestListAndAssignRoles(t *testing.T) {
	ctx := context.Background()
	fixture := newAuthzSvcFixture(t)
	fixture.roles.roles[authzSvcRole] = domain.Role{ID: authzSvcRole, TenantID: authzSvcTenant, Code: "custom", Name: "Custom"}
	roles, total, err := fixture.svc.ListRoles(ctx, authzSvcActor, authzSvcTenant, 0, 0)
	if err != nil || len(roles) != 1 || total != 1 {
		t.Fatalf("ListRoles = %+v/%d, %v", roles, total, err)
	}
	if got, err := fixture.svc.GetRole(ctx, authzSvcActor, authzSvcTenant, authzSvcRole); err != nil || got.Code != "custom" {
		t.Fatalf("GetRole = %+v, %v", got, err)
	}
	if _, err := fixture.svc.GetRole(ctx, authzSvcActor, authzSvcTenant, "not-a-uuid"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("invalid role id err = %v", err)
	}
	fixture.roles.bindings["old-binding"] = domain.RoleBinding{ID: "old-binding", TenantID: authzSvcTenant, SubjectID: authzSvcUser, RoleID: authzSvcRole}
	if err := fixture.svc.SetMemberRoles(ctx, authzSvcTenant, authzSvcUser, []string{authzSvcRole}, authzSvcActor, time.Time{}); err != nil {
		t.Fatalf("SetMemberRoles: %v", err)
	}
	if _, ok := fixture.roles.bindings["old-binding"]; ok {
		t.Fatal("old binding was not removed")
	}
	if count := len(fixture.roles.bindings); count != 1 {
		t.Fatalf("bindings = %d, want 1", count)
	}
	if err := fixture.svc.SetMemberRoles(ctx, authzSvcTenant, authzSvcUser, []string{"019b0000-0000-7000-8000-000000000297"}, authzSvcActor, authzSvcNow); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("unvalidated role err = %v", err)
	}
	if err := fixture.svc.AssignRoles(ctx, authzSvcTenant, authzSvcUser, nil, authzSvcActor); err != nil {
		t.Fatalf("empty AssignRoles: %v", err)
	}
	fixture.roles.bindings = map[string]domain.RoleBinding{}
	before := len(fixture.audit.events)
	if err := fixture.svc.AssignRoles(ctx, authzSvcTenant, authzSvcUser, []string{authzSvcRole}, authzSvcActor); err != nil {
		t.Fatalf("AssignRoles: %v", err)
	}
	if len(fixture.audit.events) != before+1 {
		t.Fatalf("AssignRoles audit events = %d, want %d", len(fixture.audit.events), before+1)
	}
	fixture.roles.conflictRoleIDs = map[string]bool{authzSvcRole: true}
	if err := fixture.svc.AssignRoles(ctx, authzSvcTenant, authzSvcUser, []string{authzSvcRole}, authzSvcActor); err != nil {
		t.Fatalf("duplicate AssignRoles must be ignored: %v", err)
	}
	if err := fixture.svc.AssignRoles(ctx, authzSvcTenant, authzSvcUser, []string{"019b0000-0000-7000-8000-000000000297"}, authzSvcActor); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("unvalidated AssignRoles err = %v", err)
	}
}

func TestRoleManagement(t *testing.T) {
	ctx := context.Background()
	fixture := newAuthzSvcFixture(t)
	if _, err := fixture.svc.CreateRole(ctx, RoleCreateInput{ActorUserID: authzSvcActor, TenantID: authzSvcTenant, Code: "Bad Code", Name: "Bad"}); err == nil {
		t.Fatal("invalid role code must be rejected")
	}
	if _, err := fixture.svc.CreateRole(ctx, RoleCreateInput{ActorUserID: authzSvcActor, TenantID: authzSvcTenant, Code: "custom", Name: ""}); err == nil {
		t.Fatal("empty role name must be rejected")
	}
	if _, err := fixture.svc.CreateRole(ctx, RoleCreateInput{ActorUserID: authzSvcActor, TenantID: authzSvcTenant, Code: "custom", Name: "Custom", PermissionIDs: []string{"not-a-uuid"}}); !errors.Is(err, domain.ErrPermissionNotFound) {
		t.Fatalf("invalid permission id err = %v", err)
	}
	if _, err := fixture.svc.CreateRole(ctx, RoleCreateInput{ActorUserID: authzSvcActor, TenantID: authzSvcTenant, Code: "custom", Name: "Custom", PermissionIDs: []string{"019b0000-0000-7000-8000-000000000297"}}); !errors.Is(err, domain.ErrPermissionNotFound) {
		t.Fatalf("missing permission err = %v", err)
	}
	fixture.catalog.permissions = append(fixture.catalog.permissions, applicationdomain.Permission{
		ID: "019b0000-0000-7000-8000-000000000212", AppID: authzSvcApp,
		PermissionKey: "iam.role.manage", ResourceType: "iam.role", Action: "manage",
	})
	if _, err := fixture.svc.CreateRole(ctx, RoleCreateInput{ActorUserID: authzSvcActor, TenantID: authzSvcTenant, Code: "custom", Name: "Custom", PermissionIDs: []string{"019b0000-0000-7000-8000-000000000212"}}); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("system permission on custom role err = %v, want ErrForbidden", err)
	}
	role, err := fixture.svc.CreateRole(ctx, RoleCreateInput{
		ActorUserID: authzSvcActor, TenantID: authzSvcTenant, Code: "custom", Name: "Custom",
		Description: " custom role ", PermissionIDs: []string{authzSvcPerm, authzSvcPerm},
	})
	if err != nil {
		t.Fatalf("CreateRole: %v", err)
	}
	if role.ID == "" || len(role.PermissionIDs) != 1 || role.Description != "custom role" {
		t.Fatalf("role = %+v", role)
	}
	if updated, err := fixture.svc.UpdateRole(ctx, RoleUpdateInput{ActorUserID: authzSvcActor, TenantID: authzSvcTenant, RoleID: role.ID, Name: "Renamed"}); err != nil || updated.Name != "Renamed" {
		t.Fatalf("UpdateRole = %+v, %v", updated, err)
	}
	if _, err := fixture.svc.UpdateRole(ctx, RoleUpdateInput{ActorUserID: authzSvcActor, TenantID: authzSvcTenant, RoleID: role.ID, Name: ""}); err == nil {
		t.Fatal("empty role name update must be rejected")
	}
	if result, err := fixture.svc.SetRolePermissions(ctx, RolePermissionsInput{ActorUserID: authzSvcActor, TenantID: authzSvcTenant, RoleID: role.ID}); err != nil || len(result.PermissionIDs) != 0 {
		t.Fatalf("SetRolePermissions = %+v, %v", result, err)
	}
	systemRoleID := "019b0000-0000-7000-8000-000000000213"
	fixture.roles.roles[systemRoleID] = domain.Role{ID: systemRoleID, TenantID: authzSvcTenant, Code: "tenant_admin", IsSystem: true}
	if _, err := fixture.svc.UpdateRole(ctx, RoleUpdateInput{ActorUserID: authzSvcActor, TenantID: authzSvcTenant, RoleID: systemRoleID, Name: "x"}); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("system role update err = %v", err)
	}
	if err := fixture.svc.DeleteRole(ctx, authzSvcActor, authzSvcTenant, systemRoleID); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("system role delete err = %v", err)
	}
	if err := fixture.svc.DeleteRole(ctx, authzSvcActor, authzSvcTenant, role.ID); err != nil {
		t.Fatalf("DeleteRole: %v", err)
	}
	if _, ok := fixture.roles.roles[role.ID]; ok {
		t.Fatal("deleted role is still present")
	}
}

func TestBindingManagement(t *testing.T) {
	ctx := context.Background()
	fixture := newAuthzSvcFixture(t)
	fixture.roles.roles[authzSvcRole] = domain.Role{ID: authzSvcRole, TenantID: authzSvcTenant, Code: "custom"}
	if _, err := fixture.svc.CreateBinding(ctx, BindingCreateInput{ActorUserID: authzSvcActor, TenantID: authzSvcTenant, SubjectType: "service", SubjectID: authzSvcUser, RoleID: authzSvcRole}); err == nil {
		t.Fatal("non-user subject type must be rejected")
	}
	if _, err := fixture.svc.CreateBinding(ctx, BindingCreateInput{ActorUserID: authzSvcActor, TenantID: authzSvcTenant, SubjectID: "not-a-uuid", RoleID: authzSvcRole}); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("invalid subject err = %v", err)
	}
	if _, err := fixture.svc.CreateBinding(ctx, BindingCreateInput{ActorUserID: authzSvcActor, TenantID: authzSvcTenant, SubjectID: "019b0000-0000-7000-8000-000000000298", RoleID: authzSvcRole}); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("unknown subject err = %v", err)
	}
	if _, err := fixture.svc.CreateBinding(ctx, BindingCreateInput{ActorUserID: authzSvcActor, TenantID: authzSvcTenant, SubjectID: authzSvcUser, RoleID: "019b0000-0000-7000-8000-000000000297"}); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("unknown role err = %v", err)
	}
	binding, err := fixture.svc.CreateBinding(ctx, BindingCreateInput{
		ActorUserID: authzSvcActor, TenantID: authzSvcTenant, SubjectID: authzSvcUser, RoleID: authzSvcRole,
	})
	if err != nil {
		t.Fatalf("CreateBinding: %v", err)
	}
	if _, err := fixture.svc.CreateBinding(ctx, BindingCreateInput{
		ActorUserID: authzSvcActor, TenantID: authzSvcTenant, SubjectID: authzSvcUser, RoleID: authzSvcRole,
	}); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("duplicate binding err = %v, want ErrConflict", err)
	}
	if bindings, total, err := fixture.svc.ListBindings(ctx, authzSvcActor, authzSvcTenant, authzSvcUser, "", 0, 0); err != nil || len(bindings) != 1 || total != 1 {
		t.Fatalf("ListBindings = %+v/%d, %v", bindings, total, err)
	}
	if err := fixture.svc.DeleteBinding(ctx, authzSvcActor, authzSvcTenant, binding.ID); err != nil {
		t.Fatalf("DeleteBinding: %v", err)
	}
	if len(fixture.roles.bindings) != 0 {
		t.Fatalf("bindings = %+v", fixture.roles.bindings)
	}
}

func TestAdminGrantManagement(t *testing.T) {
	ctx := context.Background()
	fixture := newAuthzSvcFixture(t)
	fixture.access.grants = []domain.ResourceGrant{authzSvcTestGrant()}
	grants, total, err := fixture.svc.ListAdminGrants(ctx, authzSvcActor, authzSvcTenant, 10, 0)
	if err != nil || len(grants) != 1 || total != 1 {
		t.Fatalf("ListAdminGrants = %+v/%d, %v", grants, total, err)
	}
	base := GrantInput{
		TenantID: authzSvcTenant, ResourceType: "client-app.workflow", ResourceID: "workflow-1",
		SubjectID: authzSvcUser, PermissionKey: "client-app.workflow.read", ActingUserID: authzSvcActor,
	}
	if _, err := fixture.svc.CreateAdminGrant(ctx, authzSvcActor, GrantInput{
		TenantID: authzSvcTenant, ResourceType: "client-app.workflow", SubjectID: authzSvcUser, PermissionKey: "client-app.workflow.unknown",
	}); !errors.Is(err, domain.ErrPermissionNotFound) {
		t.Fatalf("unknown permission err = %v", err)
	}
	invalid := []func(*GrantInput){
		func(g *GrantInput) { g.ResourceType = "other.type" },
		func(g *GrantInput) { g.SubjectType = "service" },
		func(g *GrantInput) { g.SubjectID = "not-a-uuid" },
		func(g *GrantInput) { g.SubjectID = "019b0000-0000-7000-8000-000000000298" },
		func(g *GrantInput) { expired := authzSvcNow.Add(-time.Hour); g.ExpiresAt = &expired },
	}
	for index, mutate := range invalid {
		input := base
		mutate(&input)
		if _, err := fixture.svc.CreateAdminGrant(ctx, authzSvcActor, input); err == nil {
			t.Fatalf("invalid admin grant %d must be rejected", index)
		}
	}
	created, err := fixture.svc.CreateAdminGrant(ctx, authzSvcActor, base)
	if err != nil {
		t.Fatalf("CreateAdminGrant: %v", err)
	}
	if created.GrantedByUserID != authzSvcActor || created.SubjectType != "user" {
		t.Fatalf("created grant = %+v", created)
	}
	if err := fixture.svc.DeleteAdminGrant(ctx, authzSvcActor, authzSvcTenant, created.ID); err != nil {
		t.Fatalf("DeleteAdminGrant: %v", err)
	}
	foreignTenant := "019b0000-0000-7000-8000-000000000299"
	fixture.access.tenants[foreignTenant] = true
	fixture.access.grants = []domain.ResourceGrant{authzSvcTestGrant()}
	if err := fixture.svc.DeleteAdminGrant(ctx, authzSvcActor, foreignTenant, authzSvcGrant); !errors.Is(err, domain.ErrGrantNotFound) {
		t.Fatalf("cross tenant delete err = %v, want ErrGrantNotFound", err)
	}
	if err := fixture.svc.DeleteAdminGrant(ctx, authzSvcActor, authzSvcTenant, "019b0000-0000-7000-8000-000000000297"); !errors.Is(err, domain.ErrGrantNotFound) {
		t.Fatalf("missing grant err = %v, want ErrGrantNotFound", err)
	}
}

func TestAuditFailurePropagatesForAdminWrites(t *testing.T) {
	ctx := context.Background()
	fixture := newAuthzSvcFixture(t)
	fixture.roles.roles[authzSvcRole] = domain.Role{ID: authzSvcRole, TenantID: authzSvcTenant, Code: "custom"}
	fixture.audit.err = errors.New("audit down")
	if _, err := fixture.svc.CreateRole(ctx, RoleCreateInput{ActorUserID: authzSvcActor, TenantID: authzSvcTenant, Code: "custom", Name: "Custom"}); err == nil || !strings.Contains(err.Error(), "audit down") {
		t.Fatalf("CreateRole audit failure err = %v", err)
	}
	if err := fixture.svc.recordAudit(ctx, auditdomain.AuditEvent{}); err == nil || !strings.Contains(err.Error(), "audit down") {
		t.Fatalf("recordAudit failure err = %v", err)
	}
}
