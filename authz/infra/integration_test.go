// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM authz/infra/integration_test
// +----------------------------------------------------------------------
package infra

import (
	"context"
	"os"
	"testing"
	"time"

	identitydomain "github.com/darkerjoe/lioniam/identity/domain"
	identityinfra "github.com/darkerjoe/lioniam/identity/infra"
	"github.com/darkerjoe/lioniam/platform/database"
	"github.com/darkerjoe/lioniam/platform/ids"
	tenancydomain "github.com/darkerjoe/lioniam/tenancy/domain"
	tenancyinfra "github.com/darkerjoe/lioniam/tenancy/infra"
)

func TestTenantAdminRoleProvisioningAndInvitationBinding(t *testing.T) {
	dsn := os.Getenv("LIONIAM_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("LIONIAM_TEST_DB_DSN is not set")
	}
	ctx := context.Background()
	pool, err := database.Open(ctx, dsn, database.Options{ConnectTimeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	defer pool.Close()
	now := time.Now().UTC().Truncate(time.Second)

	tenantID := ids.MustNew()
	tenant, err := tenancydomain.NewTenant(tenancydomain.NewTenantParams{
		ID: tenantID, Name: "Role Tenant", Slug: "role-test-" + tenantID, Status: tenancydomain.TenantActive,
		CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("new tenant: %v", err)
	}
	if err := tenancyinfra.NewTenantStore(pool).Create(ctx, tenant); err != nil {
		t.Fatalf("create tenant: %v", err)
	}
	userID := ids.MustNew()
	user, err := identitydomain.NewUser(identitydomain.NewUserParams{
		ID: userID, Email: "role-test-" + userID + "@example.com", DisplayName: "Role User",
		Status: identitydomain.UserActive, CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("new user: %v", err)
	}
	if err := identityinfra.NewUserStore(pool).Create(ctx, user); err != nil {
		t.Fatalf("create user: %v", err)
	}

	roles := NewRoleStore(pool)
	if err := roles.ProvisionTenantAdmin(ctx, tenantID, ids.MustNew(), now); err != nil {
		t.Fatalf("provision tenant admin: %v", err)
	}
	role, err := roles.FindByTenantCode(ctx, tenantID, "tenant_admin")
	if err != nil || role.ID == "" {
		t.Fatalf("find tenant_admin: %+v, %v", role, err)
	}
	if err := roles.ValidateTenantRoles(ctx, tenantID, []string{role.ID}); err != nil {
		t.Fatalf("validate role: %v", err)
	}

	invitationID := ids.MustNew()
	invitations := tenancyinfra.NewInvitationStore(pool)
	if err := invitations.Create(ctx, tenancydomain.Invitation{
		ID: invitationID, TenantID: tenantID, Email: "invitee-" + invitationID + "@example.com",
		TokenHash: "hash-" + invitationID, Status: tenancydomain.InvitationPending,
		ExpiresAt: now.Add(time.Hour), CreatedAt: now,
	}); err != nil {
		t.Fatalf("create invitation: %v", err)
	}
	if err := invitations.CreateRoleLinks(ctx, invitationID, []string{role.ID}); err != nil {
		t.Fatalf("link invitation role: %v", err)
	}
	if err := roles.BindInvitationRoles(ctx, invitationID, tenantID, userID, "", now); err != nil {
		t.Fatalf("bind invitation roles: %v", err)
	}
	var bindings int
	if err := database.Conn(ctx, pool).QueryRow(ctx, `SELECT count(*) FROM role_bindings
		WHERE tenant_id = $1::uuid AND subject_id = $2::uuid AND role_id = $3::uuid`, tenantID, userID, role.ID).Scan(&bindings); err != nil {
		t.Fatalf("count role bindings: %v", err)
	}
	if bindings != 1 {
		t.Fatalf("role bindings = %d, want 1", bindings)
	}
	var permissions int
	if err := database.Conn(ctx, pool).QueryRow(ctx, `SELECT count(*) FROM role_permissions WHERE role_id = $1::uuid`, role.ID).Scan(&permissions); err != nil {
		t.Fatalf("count role permissions: %v", err)
	}
	if permissions != len(tenantAdminPermissions) {
		t.Fatalf("role permissions = %d, want %d", permissions, len(tenantAdminPermissions))
	}

	if err := roles.ProvisionTenantMember(ctx, tenantID, ids.MustNew(), now); err != nil {
		t.Fatalf("provision tenant member: %v", err)
	}
	if err := roles.AssignRoleByCode(ctx, tenantID, userID, "member", "", now); err != nil {
		t.Fatalf("assign member role: %v", err)
	}
	var memberBindings int
	if err := database.Conn(ctx, pool).QueryRow(ctx, `SELECT count(*) FROM role_bindings rb
		JOIN roles r ON r.id = rb.role_id
		WHERE rb.tenant_id = $1::uuid AND rb.subject_id = $2::uuid AND r.code = 'member'`, tenantID, userID).Scan(&memberBindings); err != nil {
		t.Fatalf("count member bindings: %v", err)
	}
	if memberBindings != 1 {
		t.Fatalf("member bindings = %d, want 1", memberBindings)
	}
}
