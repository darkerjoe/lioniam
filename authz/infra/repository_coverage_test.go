// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Authz PostgreSQL repository coverage tests
// +----------------------------------------------------------------------
package infra

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/darkerjoe/lioniam/authz/domain"
	identitydomain "github.com/darkerjoe/lioniam/identity/domain"
	identityinfra "github.com/darkerjoe/lioniam/identity/infra"
	"github.com/darkerjoe/lioniam/platform/database"
	"github.com/darkerjoe/lioniam/platform/ids"
	tenancydomain "github.com/darkerjoe/lioniam/tenancy/domain"
	tenancyinfra "github.com/darkerjoe/lioniam/tenancy/infra"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	authzCoveragePermissionID = "019b0000-0000-7000-8000-000000000104"
	authzCoverageAppID        = "019b0000-0000-7000-8000-000000000001"
	authzCoveragePermission   = "iam.role.manage"
)

func openAuthzCoveragePool(t *testing.T, ctx context.Context) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv("LIONIAM_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("LIONIAM_TEST_DB_DSN is not set")
	}
	pool, err := database.Open(ctx, dsn, database.Options{ConnectTimeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	t.Cleanup(func() { pool.Close() })
	return pool
}

func authzCoverageSetup(t *testing.T, ctx context.Context, pool *pgxpool.Pool, now time.Time) (string, string) {
	t.Helper()
	userID := ids.MustNew()
	user, err := identitydomain.NewUser(identitydomain.NewUserParams{
		ID: userID, Email: "authz-coverage-" + userID + "@example.com", DisplayName: "Authz Coverage",
		Status: identitydomain.UserActive, CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("new user: %v", err)
	}
	if err := identityinfra.NewUserStore(pool).Create(ctx, user); err != nil {
		t.Fatalf("create user: %v", err)
	}
	tenantID := ids.MustNew()
	tenant, err := tenancydomain.NewTenant(tenancydomain.NewTenantParams{
		ID: tenantID, Name: "Authz Coverage", Slug: "authz-coverage-" + tenantID,
		Status: tenancydomain.TenantActive, CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("new tenant: %v", err)
	}
	if err := tenancyinfra.NewTenantStore(pool).Create(ctx, tenant); err != nil {
		t.Fatalf("create tenant: %v", err)
	}
	joinedAt := now
	if err := tenancyinfra.NewMembershipStore(pool).Create(ctx, tenancydomain.Membership{
		ID: ids.MustNew(), TenantID: tenantID, UserID: userID, Status: tenancydomain.MembershipActive,
		IsHome: true, JoinedAt: &joinedAt, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("create membership: %v", err)
	}
	return tenantID, userID
}

func authzCoverageRole(t *testing.T, ctx context.Context, pool *pgxpool.Pool, tenantID string, now time.Time) domain.Role {
	t.Helper()
	roleID := ids.MustNew()
	role := domain.Role{
		ID: roleID, TenantID: tenantID, Code: "coverage_" + roleID,
		Name: "Coverage Role", Description: "Coverage", CreatedAt: now, UpdatedAt: now,
	}
	if err := NewRoleStore(pool).CreateRole(ctx, role, []string{authzCoveragePermissionID}, now); err != nil {
		t.Fatalf("create role: %v", err)
	}
	return role
}

func TestAuthzAccessStoreCoverage(t *testing.T) {
	ctx := context.Background()
	pool := openAuthzCoveragePool(t, ctx)
	now := time.Now().UTC().Truncate(time.Second)
	tenantID, userID := authzCoverageSetup(t, ctx, pool, now)
	role := authzCoverageRole(t, ctx, pool, tenantID, now)
	roles := NewRoleStore(pool)
	binding := domain.RoleBinding{
		ID: ids.MustNew(), TenantID: tenantID, SubjectType: "user", SubjectID: userID,
		RoleID: role.ID, CreatedAt: now,
	}
	if err := roles.CreateBinding(ctx, binding); err != nil {
		t.Fatalf("create binding: %v", err)
	}

	access := NewAccessStore(pool)
	tenantIDs, homeTenantID, err := access.ListActiveTenants(ctx, userID)
	if err != nil || homeTenantID != tenantID || len(tenantIDs) != 1 || tenantIDs[0] != tenantID {
		t.Fatalf("active tenants = %+v home=%q, %v", tenantIDs, homeTenantID, err)
	}
	if active, err := access.TenantActive(ctx, tenantID); err != nil || !active {
		t.Fatalf("tenant active = %v, %v", active, err)
	}
	if active, err := access.TenantActive(ctx, ids.MustNew()); err != nil || active {
		t.Fatalf("missing tenant active = %v, %v", active, err)
	}
	if allowed, err := access.HasRolePermission(ctx, tenantID, userID, authzCoveragePermission); err != nil || !allowed {
		t.Fatalf("role permission = %v, %v", allowed, err)
	}
	if allowed, err := access.HasRolePermission(ctx, tenantID, userID, "iam.unknown"); err != nil || allowed {
		t.Fatalf("unknown role permission = %v, %v", allowed, err)
	}
	adminAccess, err := access.ListAdminAccess(ctx, userID, false)
	if err != nil || len(adminAccess) != 1 || adminAccess[0].TenantID != tenantID || len(adminAccess[0].Permissions) == 0 {
		t.Fatalf("member admin access = %+v, %v", adminAccess, err)
	}
	platformAccess, err := access.ListAdminAccess(ctx, userID, true)
	if err != nil {
		t.Fatalf("platform admin access: %v", err)
	}
	foundTenant := false
	for _, item := range platformAccess {
		if item.TenantID == tenantID {
			foundTenant = true
		}
	}
	if !foundTenant {
		t.Fatalf("platform admin access missing tenant: %+v", platformAccess)
	}

	expiresAt := now.Add(time.Hour)
	grant := domain.ResourceGrant{
		ID: ids.MustNew(), TenantID: tenantID, ResourceType: "iam.role", ResourceID: "role-" + ids.MustNew(),
		SubjectType: "user", SubjectID: userID, PermissionKey: authzCoveragePermission,
		GrantedByUserID: userID, ExpiresAt: &expiresAt, CreatedAt: now,
	}
	if err := access.CreateGrant(ctx, grant); err != nil {
		t.Fatalf("create grant: %v", err)
	}
	if allowed, err := access.HasResourceGrant(ctx, tenantID, grant.ResourceType, grant.ResourceID, userID, grant.PermissionKey, now); err != nil || !allowed {
		t.Fatalf("resource grant = %v, %v", allowed, err)
	}
	if allowed, err := access.HasResourceGrant(ctx, tenantID, grant.ResourceType, grant.ResourceID, userID, grant.PermissionKey, expiresAt.Add(time.Minute)); err != nil || allowed {
		t.Fatalf("expired resource grant = %v, %v", allowed, err)
	}
	if err := access.CreateGrant(ctx, grant); !errors.Is(err, domain.ErrGrantConflict) {
		t.Fatalf("duplicate grant err = %v, want ErrGrantConflict", err)
	}
	if got, err := access.FindGrantByID(ctx, grant.ID); err != nil || got.ID != grant.ID || got.ExpiresAt == nil {
		t.Fatalf("find grant = %+v, %v", got, err)
	}
	if _, err := access.FindGrantByID(ctx, ids.MustNew()); !errors.Is(err, domain.ErrGrantNotFound) {
		t.Fatalf("missing grant err = %v", err)
	}
	filter := domain.GrantFilter{TenantID: tenantID, AppID: authzCoverageAppID, ResourceType: grant.ResourceType, ResourceID: grant.ResourceID, Limit: 10}
	if grants, err := access.ListGrants(ctx, filter); err != nil || len(grants) != 1 || grants[0].ID != grant.ID {
		t.Fatalf("list grants = %+v, %v", grants, err)
	}
	if total, err := access.CountGrants(ctx, filter); err != nil || total != 1 {
		t.Fatalf("count grants = %d, %v", total, err)
	}
	revision, err := access.GetRevision(ctx, tenantID)
	if err != nil || revision == "" {
		t.Fatalf("revision = %q, %v", revision, err)
	}
	if err := access.IncrementRevision(ctx, tenantID, now); err != nil {
		t.Fatalf("increment revision: %v", err)
	}
	if next, err := access.GetRevision(ctx, tenantID); err != nil || next == revision {
		t.Fatalf("revision after increment = %q (before %q), %v", next, revision, err)
	}
	if err := access.IncrementAllRevisions(ctx, now.Add(time.Second)); err != nil {
		t.Fatalf("increment all revisions: %v", err)
	}
	if err := access.DeleteGrant(ctx, grant.ID); err != nil {
		t.Fatalf("delete grant: %v", err)
	}
	if err := access.DeleteGrant(ctx, grant.ID); !errors.Is(err, domain.ErrGrantNotFound) {
		t.Fatalf("delete missing grant err = %v", err)
	}
}

func TestAuthzPlatformAdminStoreCoverage(t *testing.T) {
	ctx := context.Background()
	pool := openAuthzCoveragePool(t, ctx)
	now := time.Now().UTC().Truncate(time.Second)
	_, actorID := authzCoverageSetup(t, ctx, pool, now)
	targetID := ids.MustNew()
	target, err := identitydomain.NewUser(identitydomain.NewUserParams{
		ID: targetID, Email: "platform-admin-" + targetID + "@example.com", DisplayName: "Platform Target",
		Status: identitydomain.UserActive, CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("new target user: %v", err)
	}
	if err := identityinfra.NewUserStore(pool).Create(ctx, target); err != nil {
		t.Fatalf("create target user: %v", err)
	}
	store := NewPlatformAdminStore(pool)
	if admin, err := store.IsPlatformAdmin(ctx, targetID); err != nil || admin {
		t.Fatalf("fresh user admin = %v, %v", admin, err)
	}
	if err := store.Grant(ctx, targetID, actorID); err != nil {
		t.Fatalf("grant platform admin: %v", err)
	}
	if err := store.Grant(ctx, targetID, actorID); err != nil {
		t.Fatalf("idempotent grant: %v", err)
	}
	if admin, err := store.IsPlatformAdmin(ctx, targetID); err != nil || !admin {
		t.Fatalf("user admin after grant = %v, %v", admin, err)
	}
	if total, err := store.Count(ctx); err != nil || total < 1 {
		t.Fatalf("platform admin count = %d, %v", total, err)
	}
	if list, total, err := store.List(ctx, 100, 0); err != nil || total < 1 || len(list) == 0 {
		t.Fatalf("list platform admins total=%d len=%d err=%v", total, len(list), err)
	}
	if got, err := store.FindByUserID(ctx, targetID); err != nil || got.UserID != targetID || got.DisplayName != "Platform Target" {
		t.Fatalf("find platform admin = %+v, %v", got, err)
	}
	if err := store.Revoke(ctx, targetID); err != nil {
		t.Fatalf("revoke platform admin: %v", err)
	}
	if err := store.Revoke(ctx, targetID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("second revoke err = %v, want ErrNotFound", err)
	}
	if _, err := store.FindByUserID(ctx, targetID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("find revoked admin err = %v, want ErrNotFound", err)
	}
}

func TestAuthzRoleStoreCoverage(t *testing.T) {
	ctx := context.Background()
	pool := openAuthzCoveragePool(t, ctx)
	now := time.Now().UTC().Truncate(time.Second)
	tenantID, userID := authzCoverageSetup(t, ctx, pool, now)
	store := NewRoleStore(pool)
	role := authzCoverageRole(t, ctx, pool, tenantID, now)

	if got, err := store.FindByID(ctx, role.ID); err != nil || got.Code != role.Code || len(got.PermissionIDs) != 1 {
		t.Fatalf("find role by id = %+v, %v", got, err)
	}
	if got, err := store.FindRoleByID(ctx, tenantID, role.ID); err != nil || got.ID != role.ID {
		t.Fatalf("find role by tenant = %+v, %v", got, err)
	}
	if _, err := store.FindRoleByID(ctx, tenantID, ids.MustNew()); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("missing role err = %v", err)
	}
	if _, err := store.FindByTenantCode(ctx, tenantID, "missing_code"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("missing role code err = %v", err)
	}
	if roles, total, err := store.ListRoles(ctx, tenantID, 10, 0); err != nil || total < 1 || len(roles) == 0 {
		t.Fatalf("list roles total=%d len=%d err=%v", total, len(roles), err)
	}
	if err := store.ValidateTenantRoles(ctx, tenantID, []string{role.ID}); err != nil {
		t.Fatalf("validate role: %v", err)
	}
	if err := store.ValidateTenantRoles(ctx, tenantID, []string{ids.MustNew()}); err == nil {
		t.Fatal("unknown role must fail validation")
	}
	if err := store.CreateRole(ctx, role, []string{authzCoveragePermissionID}, now); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("duplicate role err = %v, want ErrConflict", err)
	}
	role.Name = "Coverage Role Updated"
	role.Description = "Updated"
	role.UpdatedAt = now.Add(time.Minute)
	if err := store.UpdateRole(ctx, role, now.Add(time.Minute)); err != nil {
		t.Fatalf("update role: %v", err)
	}
	if got, err := store.FindRoleByID(ctx, tenantID, role.ID); err != nil || got.Name != "Coverage Role Updated" {
		t.Fatalf("updated role = %+v, %v", got, err)
	}
	missing := role
	missing.ID = ids.MustNew()
	if err := store.UpdateRole(ctx, missing, now); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("update missing role err = %v", err)
	}
	if err := store.SetRolePermissions(ctx, tenantID, role.ID, nil, now.Add(2*time.Minute)); err != nil {
		t.Fatalf("clear role permissions: %v", err)
	}
	if got, err := store.FindRoleByID(ctx, tenantID, role.ID); err != nil || len(got.PermissionIDs) != 0 {
		t.Fatalf("role after clearing permissions = %+v, %v", got, err)
	}
	if err := store.SetRolePermissions(ctx, tenantID, ids.MustNew(), nil, now); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("set permissions on missing role err = %v", err)
	}

	binding := domain.RoleBinding{
		ID: ids.MustNew(), TenantID: tenantID, SubjectType: "user", SubjectID: userID,
		RoleID: role.ID, GrantedByUserID: userID, CreatedAt: now,
	}
	if err := store.CreateBinding(ctx, binding); err != nil {
		t.Fatalf("create binding: %v", err)
	}
	if err := store.CreateBinding(ctx, binding); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("duplicate binding err = %v, want ErrConflict", err)
	}
	if got, err := store.FindBindingByID(ctx, binding.ID); err != nil || got.ID != binding.ID || got.SubjectID != userID {
		t.Fatalf("find binding = %+v, %v", got, err)
	}
	if _, err := store.FindBindingByID(ctx, ids.MustNew()); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("missing binding err = %v", err)
	}
	if bindings, total, err := store.ListBindings(ctx, tenantID, userID, role.ID, 10, 0); err != nil || total != 1 || len(bindings) != 1 {
		t.Fatalf("list bindings total=%d len=%d err=%v", total, len(bindings), err)
	}
	if err := store.DeleteBinding(ctx, tenantID, binding.ID, now.Add(3*time.Minute)); err != nil {
		t.Fatalf("delete binding: %v", err)
	}
	if err := store.DeleteBinding(ctx, tenantID, binding.ID, now); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("delete missing binding err = %v", err)
	}
	if err := store.DeleteRole(ctx, tenantID, role.ID, now.Add(4*time.Minute)); err != nil {
		t.Fatalf("delete role: %v", err)
	}
	if _, err := store.FindRoleByID(ctx, tenantID, role.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("deleted role err = %v", err)
	}
	if err := store.DeleteRole(ctx, tenantID, role.ID, now); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("delete missing role err = %v", err)
	}
}
