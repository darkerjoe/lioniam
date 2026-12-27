// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Tenancy PostgreSQL repository coverage tests
// +----------------------------------------------------------------------
package infra

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	identitydomain "github.com/darkerjoe/lioniam/identity/domain"
	identityinfra "github.com/darkerjoe/lioniam/identity/infra"
	"github.com/darkerjoe/lioniam/platform/database"
	"github.com/darkerjoe/lioniam/platform/ids"
	"github.com/darkerjoe/lioniam/tenancy/domain"
	"github.com/jackc/pgx/v5/pgxpool"
)

func openTenancyCoveragePool(t *testing.T, ctx context.Context) *pgxpool.Pool {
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

func TestTenancyRepositoryCoverage(t *testing.T) {
	ctx := context.Background()
	pool := openTenancyCoveragePool(t, ctx)
	now := time.Now().UTC().Truncate(time.Second)

	userID := ids.MustNew()
	user, err := identitydomain.NewUser(identitydomain.NewUserParams{
		ID: userID, Email: "tenancy-coverage-" + userID + "@example.com", DisplayName: "Tenancy User",
		Status: identitydomain.UserActive, CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("new user: %v", err)
	}
	if err := identityinfra.NewUserStore(pool).Create(ctx, user); err != nil {
		t.Fatalf("create user: %v", err)
	}

	tenantID := ids.MustNew()
	slug := "tenancy-coverage-" + tenantID
	tenantStore := NewTenantStore(pool)
	tenant, err := domain.NewTenant(domain.NewTenantParams{
		ID: tenantID, Name: "Tenancy Coverage", Slug: slug, Status: domain.TenantActive,
		CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("new tenant: %v", err)
	}
	if err := tenantStore.Create(ctx, tenant); err != nil {
		t.Fatalf("create tenant: %v", err)
	}
	if got, err := tenantStore.FindByID(ctx, tenantID); err != nil || got.Slug() != slug {
		t.Fatalf("find tenant by id = %+v, %v", got, err)
	}
	if got, err := tenantStore.FindBySlug(ctx, slug); err != nil || got.ID() != tenantID {
		t.Fatalf("find tenant by slug = %+v, %v", got, err)
	}
	if _, err := tenantStore.FindByID(ctx, ids.MustNew()); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("missing tenant err = %v, want ErrNotFound", err)
	}
	if items, total, err := tenantStore.List(ctx, string(domain.TenantActive), 100, 0); err != nil || total < 1 || len(items) == 0 {
		t.Fatalf("list tenants total=%d len=%d err=%v", total, len(items), err)
	}
	updatedTenant, err := domain.NewTenant(domain.NewTenantParams{
		ID: tenantID, Name: "Tenancy Coverage Updated", Slug: slug, Status: domain.TenantDisabled,
		CreatedAt: now, UpdatedAt: now.Add(time.Minute),
	})
	if err != nil {
		t.Fatalf("new updated tenant: %v", err)
	}
	if err := tenantStore.Update(ctx, updatedTenant); err != nil {
		t.Fatalf("update tenant: %v", err)
	}
	if got, err := tenantStore.FindByID(ctx, tenantID); err != nil || got.Name() != "Tenancy Coverage Updated" || got.Status() != domain.TenantDisabled {
		t.Fatalf("updated tenant = %+v, %v", got, err)
	}

	membershipStore := NewMembershipStore(pool)
	membershipID := ids.MustNew()
	joinedAt := now
	membership := domain.Membership{
		ID: membershipID, TenantID: tenantID, UserID: userID, Status: domain.MembershipActive,
		IsHome: true, JoinedAt: &joinedAt, CreatedAt: now, UpdatedAt: now,
	}
	if err := membershipStore.Create(ctx, membership); err != nil {
		t.Fatalf("create membership: %v", err)
	}
	if got, err := membershipStore.FindByTenantUser(ctx, tenantID, userID); err != nil || got.ID != membershipID {
		t.Fatalf("find membership = %+v, %v", got, err)
	}
	if active, err := membershipStore.HasActiveMembership(ctx, userID); err != nil || !active {
		t.Fatalf("has active membership = %v, %v", active, err)
	}
	if items, total, err := membershipStore.List(ctx, tenantID, 10, 0); err != nil || total != 1 || len(items) != 1 {
		t.Fatalf("list memberships total=%d len=%d err=%v", total, len(items), err)
	}
	membership.Status = domain.MembershipDisabled
	membership.IsHome = false
	membership.UpdatedAt = now.Add(time.Minute)
	if err := membershipStore.Update(ctx, membership); err != nil {
		t.Fatalf("update membership: %v", err)
	}
	if active, err := membershipStore.HasActiveMembership(ctx, userID); err != nil || active {
		t.Fatalf("disabled membership still active: %v, %v", active, err)
	}
	if _, err := membershipStore.FindByTenantUser(ctx, ids.MustNew(), userID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("missing membership err = %v, want ErrNotFound", err)
	}

	roleID := ids.MustNew()
	if _, err := database.Conn(ctx, pool).Exec(ctx, `INSERT INTO roles (id, tenant_id, code, name)
		VALUES ($1::uuid, $2::uuid, $3, 'Invite Role')`, roleID, tenantID, "invite_role_"+roleID); err != nil {
		t.Fatalf("create role: %v", err)
	}
	invitationStore := NewInvitationStore(pool)
	invitationID := ids.MustNew()
	invitation := domain.Invitation{
		ID: invitationID, TenantID: tenantID, Email: "invitee-" + invitationID + "@example.com",
		TokenHash: "tenancy-invite-" + ids.MustNew(), Status: domain.InvitationPending,
		InvitedByUserID: userID, ExpiresAt: now.Add(time.Hour), CreatedAt: now,
	}
	if err := invitationStore.Create(ctx, invitation); err != nil {
		t.Fatalf("create invitation: %v", err)
	}
	if got, err := invitationStore.FindByID(ctx, invitationID); err != nil || got.Email != invitation.Email {
		t.Fatalf("find invitation = %+v, %v", got, err)
	}
	if got, err := invitationStore.FindPendingByTokenHash(ctx, invitation.TokenHash, now); err != nil || got.ID != invitationID {
		t.Fatalf("find pending invitation = %+v, %v", got, err)
	}
	if got, err := invitationStore.FindPendingByTenantEmail(ctx, tenantID, invitation.Email); err != nil || got.ID != invitationID {
		t.Fatalf("find pending invitation by email = %+v, %v", got, err)
	}
	if items, total, err := invitationStore.List(ctx, tenantID, string(domain.InvitationPending), 10, 0); err != nil || total != 1 || len(items) != 1 {
		t.Fatalf("list invitations total=%d len=%d err=%v", total, len(items), err)
	}
	if roleIDs, err := invitationStore.RoleIDs(ctx, invitationID); err != nil || len(roleIDs) != 0 {
		t.Fatalf("role ids before link = %+v, %v", roleIDs, err)
	}
	if err := invitationStore.CreateRoleLinks(ctx, invitationID, []string{roleID}); err != nil {
		t.Fatalf("create role links: %v", err)
	}
	if roleIDs, err := invitationStore.RoleIDs(ctx, invitationID); err != nil || len(roleIDs) != 1 || roleIDs[0] != roleID {
		t.Fatalf("role ids after link = %+v, %v", roleIDs, err)
	}
	if err := invitationStore.Revoke(ctx, tenantID, invitationID, now.Add(2*time.Minute)); err != nil {
		t.Fatalf("revoke invitation: %v", err)
	}
	if _, err := invitationStore.FindPendingByTokenHash(ctx, invitation.TokenHash, now); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("revoked invitation err = %v, want ErrNotFound", err)
	}
	if err := invitationStore.Revoke(ctx, tenantID, invitationID, now.Add(3*time.Minute)); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("second revoke err = %v, want ErrConflict", err)
	}

	acceptedID := ids.MustNew()
	accepted := domain.Invitation{
		ID: acceptedID, TenantID: tenantID, Email: "accept-" + acceptedID + "@example.com",
		TokenHash: "tenancy-accept-" + ids.MustNew(), Status: domain.InvitationPending,
		InvitedByUserID: userID, ExpiresAt: now.Add(time.Hour), CreatedAt: now,
	}
	if err := invitationStore.Create(ctx, accepted); err != nil {
		t.Fatalf("create accepted invitation: %v", err)
	}
	if err := invitationStore.Accept(ctx, acceptedID, userID, now.Add(time.Minute)); err != nil {
		t.Fatalf("accept invitation: %v", err)
	}
	if got, err := invitationStore.FindByID(ctx, acceptedID); err != nil || got.Status != domain.InvitationAccepted || got.AcceptedByUserID != userID {
		t.Fatalf("accepted invitation = %+v, %v", got, err)
	}
	if err := invitationStore.Accept(ctx, acceptedID, userID, now.Add(2*time.Minute)); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("second accept err = %v, want ErrNotFound", err)
	}
}
