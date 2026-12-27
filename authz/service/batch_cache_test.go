// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM authz/service/batch_cache_test
// +----------------------------------------------------------------------
package service

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	applicationdomain "github.com/darkerjoe/lioniam/application/domain"
	"github.com/darkerjoe/lioniam/authz/domain"
	identitydomain "github.com/darkerjoe/lioniam/identity/domain"
)

const (
	cacheTestTenant = "019b0000-0000-7000-8000-000000000001"
	cacheTestUser   = "019b0000-0000-7000-8000-000000000002"
)

type cacheTestUsers struct {
	calls atomic.Int64
	user  identitydomain.User
}

func (f *cacheTestUsers) FindByID(context.Context, string) (identitydomain.User, error) {
	f.calls.Add(1)
	return f.user, nil
}

type cacheTestAdmins struct {
	PlatformAdminChecker
	calls atomic.Int64
}

func (f *cacheTestAdmins) IsPlatformAdmin(context.Context, string) (bool, error) {
	f.calls.Add(1)
	return false, nil
}

type cacheTestCatalog struct {
	CatalogReader
	calls      atomic.Int64
	permission applicationdomain.Permission
}

func (f *cacheTestCatalog) FindPermission(context.Context, string) (applicationdomain.Permission, error) {
	f.calls.Add(1)
	return f.permission, nil
}

type cacheTestAccess struct {
	domain.AccessRepository
	roleAllowed    bool
	grantAllowed   bool
	tenants        atomic.Int64
	tenantActive   atomic.Int64
	revision       atomic.Int64
	rolePermission atomic.Int64
	resourceGrant  atomic.Int64
}

func (f *cacheTestAccess) ListActiveTenants(context.Context, string) ([]string, string, error) {
	f.tenants.Add(1)
	return []string{cacheTestTenant}, cacheTestTenant, nil
}

func (f *cacheTestAccess) TenantActive(context.Context, string) (bool, error) {
	f.tenantActive.Add(1)
	return true, nil
}

func (f *cacheTestAccess) GetRevision(context.Context, string) (string, error) {
	f.revision.Add(1)
	return "rev-1", nil
}

func (f *cacheTestAccess) HasRolePermission(context.Context, string, string, string) (bool, error) {
	f.rolePermission.Add(1)
	return f.roleAllowed, nil
}

func (f *cacheTestAccess) HasResourceGrant(context.Context, string, string, string, string, string, time.Time) (bool, error) {
	f.resourceGrant.Add(1)
	return f.grantAllowed, nil
}

func TestAuthorizeBatchCachesWithinOneBatch(t *testing.T) {
	ctx := context.Background()
	access := &cacheTestAccess{roleAllowed: true}
	now := time.Now().UTC()
	testUser, err := identitydomain.NewUser(identitydomain.NewUserParams{
		ID: cacheTestUser, Email: cacheTestUser + "@example.com", DisplayName: "Cache User",
		Status: identitydomain.UserActive, CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("new cache user: %v", err)
	}
	users := &cacheTestUsers{user: testUser}
	admins := &cacheTestAdmins{}
	catalog := &cacheTestCatalog{permission: applicationdomain.Permission{ResourceType: "iam.member"}}
	svc := &Service{opts: AccessOptions{Access: access, Users: users, PlatformAdmins: admins, Catalog: catalog}}
	request := AuthorizeRequest{TenantID: cacheTestTenant, ResourceType: "iam.member", ResourceID: "member-1", Action: "iam.member.manage"}
	requests := make([]AuthorizeRequest, 100)
	for i := range requests {
		requests[i] = request
	}

	decisions, err := svc.AuthorizeBatch(ctx, cacheTestUser, requests)
	if err != nil {
		t.Fatalf("AuthorizeBatch: %v", err)
	}
	if len(decisions) != 100 {
		t.Fatalf("decisions = %d, want 100", len(decisions))
	}
	for _, decision := range decisions {
		if !decision.Allow {
			t.Fatalf("decision denied: %s", decision.Reason)
		}
	}
	assertCacheCalls(t, "users", users.calls.Load(), 1)
	assertCacheCalls(t, "platform admin", admins.calls.Load(), 1)
	assertCacheCalls(t, "active tenants", access.tenants.Load(), 1)
	assertCacheCalls(t, "tenant active", access.tenantActive.Load(), 1)
	assertCacheCalls(t, "revision", access.revision.Load(), 1)
	assertCacheCalls(t, "permission", catalog.calls.Load(), 1)
	assertCacheCalls(t, "role permission", access.rolePermission.Load(), 1)
	assertCacheCalls(t, "resource grant", access.resourceGrant.Load(), 0)

	if _, err := svc.AuthorizeBatch(ctx, cacheTestUser, requests); err != nil {
		t.Fatalf("second AuthorizeBatch: %v", err)
	}
	assertCacheCalls(t, "users after second batch", users.calls.Load(), 2)
	assertCacheCalls(t, "platform admin after second batch", admins.calls.Load(), 2)
	assertCacheCalls(t, "active tenants after second batch", access.tenants.Load(), 2)
	assertCacheCalls(t, "tenant active after second batch", access.tenantActive.Load(), 2)
	assertCacheCalls(t, "revision after second batch", access.revision.Load(), 2)
	assertCacheCalls(t, "permission after second batch", catalog.calls.Load(), 2)
	assertCacheCalls(t, "role permission after second batch", access.rolePermission.Load(), 2)
}

func TestAuthorizeBatchCachesResourceGrantWithinOneBatch(t *testing.T) {
	ctx := context.Background()
	access := &cacheTestAccess{grantAllowed: true}
	now := time.Now().UTC()
	testUser, err := identitydomain.NewUser(identitydomain.NewUserParams{
		ID: cacheTestUser, Email: cacheTestUser + "@example.com", DisplayName: "Cache User",
		Status: identitydomain.UserActive, CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("new cache user: %v", err)
	}
	users := &cacheTestUsers{user: testUser}
	admins := &cacheTestAdmins{}
	catalog := &cacheTestCatalog{permission: applicationdomain.Permission{ResourceType: "iam.member"}}
	svc := &Service{opts: AccessOptions{Access: access, Users: users, PlatformAdmins: admins, Catalog: catalog}}
	request := AuthorizeRequest{TenantID: cacheTestTenant, ResourceType: "iam.member", ResourceID: "member-1", Action: "iam.member.manage"}
	requests := make([]AuthorizeRequest, 100)
	for i := range requests {
		requests[i] = request
	}

	if _, err := svc.AuthorizeBatch(ctx, cacheTestUser, requests); err != nil {
		t.Fatalf("AuthorizeBatch: %v", err)
	}
	assertCacheCalls(t, "role permission", access.rolePermission.Load(), 1)
	assertCacheCalls(t, "resource grant", access.resourceGrant.Load(), 1)
}

func assertCacheCalls(t *testing.T, name string, got, want int64) {
	t.Helper()
	if got != want {
		t.Fatalf("%s calls = %d, want %d", name, got, want)
	}
}
