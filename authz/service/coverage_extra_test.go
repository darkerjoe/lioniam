// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Authz service query, DTO, and platform admin coverage tests
// +----------------------------------------------------------------------
package service

import (
	"context"
	"testing"
	"time"

	"github.com/darkerjoe/lioniam/authz/domain"
)

func TestAuthzServiceQueryNamesConstructorsAndPlatformAdmins(t *testing.T) {
	if (ListRolesQuery{}).QueryName() != "authz.roles.list" {
		t.Fatal("unexpected role query name")
	}
	if (ListRoleBindingsQuery{}).QueryName() != "authz.bindings.list" {
		t.Fatal("unexpected binding query name")
	}
	if (ListAdminGrantsQuery{}).QueryName() != "authz.grants.list" {
		t.Fatal("unexpected grant query name")
	}
	if (ListPlatformAdminsQuery{}).QueryName() != "authz.platform_admins.list" {
		t.Fatal("unexpected platform admin query name")
	}
	if _, err := NewRoleQuery(nil); err == nil {
		t.Fatal("nil role DAO must fail")
	}
	if _, err := NewRoleBindingQuery(nil); err == nil {
		t.Fatal("nil binding DAO must fail")
	}
	if _, err := NewGrantQuery(nil); err == nil {
		t.Fatal("nil grant DAO must fail")
	}
	if _, err := NewPlatformAdminQuery(nil); err == nil {
		t.Fatal("nil platform admin DAO must fail")
	}
	fixture := newAuthzSvcFixture(t)
	if admins, total, err := fixture.svc.ListPlatformAdmins(context.Background(), authzSvcActor, 0, 0); err != nil || total != 2 || len(admins) != 0 {
		t.Fatalf("ListPlatformAdmins = %+v, %d, %v", admins, total, err)
	}
	if _, _, err := fixture.svc.ListPlatformAdmins(context.Background(), authzSvcUser, 0, 0); err == nil {
		t.Fatal("non-admin user must not list platform admins")
	}
}

func TestAuthzServiceDTOMappers(t *testing.T) {
	now := time.Now().UTC()
	role := RoleDTOFrom(domain.Role{
		ID: "role-1", TenantID: "tenant-1", Code: "admin", Name: "Admin",
		PermissionIDs: []string{"perm-1"}, CreatedAt: now, UpdatedAt: now,
	})
	if role.ID != "role-1" || role.TenantID != "tenant-1" || len(role.PermissionIDs) != 1 || role.CreatedAt.IsZero() {
		t.Fatalf("RoleDTOFrom = %+v", role)
	}
	emptyRole := RoleDTOFrom(domain.Role{ID: "role-2"})
	if emptyRole.PermissionIDs == nil {
		t.Fatal("RoleDTOFrom must not return null permission IDs")
	}
	binding := RoleBindingDTOFrom(domain.RoleBinding{
		ID: "binding-1", TenantID: "tenant-1", SubjectType: "user", SubjectID: "user-1",
		RoleID: "role-1", GrantedByUserID: "admin-1", CreatedAt: now,
	})
	if binding.ID != "binding-1" || binding.GrantedByUserID == nil || *binding.GrantedByUserID != "admin-1" {
		t.Fatalf("RoleBindingDTOFrom = %+v", binding)
	}
	emptyBinding := RoleBindingDTOFrom(domain.RoleBinding{ID: "binding-2"})
	if emptyBinding.GrantedByUserID != nil {
		t.Fatalf("empty RoleBindingDTOFrom = %+v", emptyBinding)
	}
	grant := ResourceGrantDTOFrom(domain.ResourceGrant{
		ID: "grant-1", TenantID: "tenant-1", ResourceType: "application", ResourceID: "app-1",
		SubjectType: "user", SubjectID: "user-1", PermissionKey: "application.read",
		GrantedByUserID: "admin-1", CreatedAt: now,
	})
	if grant.ID != "grant-1" || grant.PermissionKey != "application.read" || grant.GrantedByUserID == nil {
		t.Fatalf("ResourceGrantDTOFrom = %+v", grant)
	}
	emptyGrant := ResourceGrantDTOFrom(domain.ResourceGrant{ID: "grant-2"})
	if emptyGrant.GrantedByUserID != nil {
		t.Fatalf("empty ResourceGrantDTOFrom = %+v", emptyGrant)
	}
	admin := PlatformAdminDTOFrom(domain.PlatformAdmin{
		UserID: "admin-1", GrantedByUserID: "admin-0", CreatedAt: now,
		DisplayName: "Platform Admin", Email: "admin@example.com",
	})
	if admin.UserID != "admin-1" || admin.GrantedByUserID == nil || admin.Email != "admin@example.com" {
		t.Fatalf("PlatformAdminDTOFrom = %+v", admin)
	}
	emptyAdmin := PlatformAdminDTOFrom(domain.PlatformAdmin{UserID: "admin-2"})
	if emptyAdmin.GrantedByUserID != nil {
		t.Fatalf("empty PlatformAdminDTOFrom = %+v", emptyAdmin)
	}
}
