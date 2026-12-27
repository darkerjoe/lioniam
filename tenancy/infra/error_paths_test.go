// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Tenancy PostgreSQL store error-path tests
// +----------------------------------------------------------------------
package infra

import (
	"context"
	"errors"
	"testing"
	"time"

	identitydomain "github.com/darkerjoe/lioniam/identity/domain"
	identityinfra "github.com/darkerjoe/lioniam/identity/infra"
	"github.com/darkerjoe/lioniam/platform/ids"
	"github.com/darkerjoe/lioniam/tenancy/domain"
)

func TestTenancyStoreErrorBranches(t *testing.T) {
	ctx := context.Background()
	pool := openTenancyCoveragePool(t, ctx)
	now := time.Now().UTC().Truncate(time.Second)
	userID := ids.MustNew()
	user, err := identitydomain.NewUser(identitydomain.NewUserParams{
		ID: userID, Email: "tenancy-errors-" + userID + "@example.com", DisplayName: "Tenancy Errors",
		Status: identitydomain.UserActive, CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("new user: %v", err)
	}
	if err := identityinfra.NewUserStore(pool).Create(ctx, user); err != nil {
		t.Fatalf("create user: %v", err)
	}

	tenantID := ids.MustNew()
	slug := "tenancy-errors-" + tenantID
	tenantStore := NewTenantStore(pool)
	tenant, err := domain.NewTenant(domain.NewTenantParams{
		ID: tenantID, Name: "Tenancy Errors", Slug: slug, Status: domain.TenantActive, CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("new tenant: %v", err)
	}
	if err := tenantStore.Create(ctx, tenant); err != nil {
		t.Fatalf("create tenant: %v", err)
	}
	duplicate, err := domain.NewTenant(domain.NewTenantParams{
		ID: ids.MustNew(), Name: "Duplicate Tenant", Slug: slug, Status: domain.TenantActive, CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("new duplicate tenant: %v", err)
	}
	if err := tenantStore.Create(ctx, duplicate); err == nil {
		t.Fatal("duplicate tenant slug must fail")
	}
	if _, err := tenantStore.FindByID(ctx, ids.MustNew()); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("missing tenant find err = %v", err)
	}
	if _, err := tenantStore.FindBySlug(ctx, "missing-"+ids.MustNew()); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("missing tenant slug err = %v", err)
	}
	missingTenant, err := domain.NewTenant(domain.NewTenantParams{
		ID: ids.MustNew(), Name: "Missing Tenant", Slug: "missing-tenant-" + ids.MustNew(),
		Status: domain.TenantActive, CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("new missing tenant: %v", err)
	}
	if err := tenantStore.Update(ctx, missingTenant); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("missing tenant update err = %v", err)
	}

	membershipStore := NewMembershipStore(pool)
	membership := domain.Membership{
		ID: ids.MustNew(), TenantID: tenantID, UserID: userID, Status: domain.MembershipActive,
		IsHome: true, CreatedAt: now, UpdatedAt: now,
	}
	if err := membershipStore.Create(ctx, membership); err != nil {
		t.Fatalf("create membership: %v", err)
	}
	duplicateMembership := membership
	duplicateMembership.ID = ids.MustNew()
	if err := membershipStore.Create(ctx, duplicateMembership); err == nil {
		t.Fatal("duplicate membership must fail")
	}
	missingMembership := membership
	missingMembership.ID = ids.MustNew()
	missingMembership.UserID = ids.MustNew()
	if err := membershipStore.Update(ctx, missingMembership); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("missing membership update err = %v", err)
	}
	if _, err := membershipStore.FindByTenantUser(ctx, ids.MustNew(), userID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("missing membership find err = %v", err)
	}

	invitationStore := NewInvitationStore(pool)
	email := "tenancy-error-invite-" + ids.MustNew() + "@example.com"
	first := domain.Invitation{
		ID: ids.MustNew(), TenantID: tenantID, Email: email, TokenHash: "error-token-" + ids.MustNew(),
		Status: domain.InvitationPending, ExpiresAt: now.Add(time.Hour), CreatedAt: now,
	}
	if err := invitationStore.Create(ctx, first); err != nil {
		t.Fatalf("create invitation: %v", err)
	}
	duplicateInvitation := first
	duplicateInvitation.ID = ids.MustNew()
	duplicateInvitation.TokenHash = "error-token-" + ids.MustNew()
	if err := invitationStore.Create(ctx, duplicateInvitation); err == nil {
		t.Fatal("duplicate pending invitation must fail")
	}
	if _, err := invitationStore.FindByID(ctx, ids.MustNew()); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("missing invitation err = %v", err)
	}
	if err := invitationStore.Revoke(ctx, ids.MustNew(), first.ID, now); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("wrong-tenant revoke err = %v", err)
	}
	if err := invitationStore.Accept(ctx, ids.MustNew(), userID, now); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("missing invitation accept err = %v", err)
	}
	if _, err := invitationStore.FindPendingByTenantEmail(ctx, tenantID, "missing-"+email); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("missing pending invitation err = %v", err)
	}
	expired := domain.Invitation{
		ID: ids.MustNew(), TenantID: tenantID, Email: "expired-" + ids.MustNew() + "@example.com",
		TokenHash: "expired-token-" + ids.MustNew(), Status: domain.InvitationPending,
		ExpiresAt: now.Add(-time.Hour), CreatedAt: now.Add(-2 * time.Hour),
	}
	if err := invitationStore.Create(ctx, expired); err != nil {
		t.Fatalf("create expired invitation: %v", err)
	}
	if _, err := invitationStore.FindPendingByTokenHash(ctx, expired.TokenHash, now); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expired invitation err = %v", err)
	}
	revoked := domain.Invitation{
		ID: ids.MustNew(), TenantID: tenantID, Email: "revoked-" + ids.MustNew() + "@example.com",
		TokenHash: "revoked-token-" + ids.MustNew(), Status: domain.InvitationRevoked,
		ExpiresAt: now.Add(time.Hour), CreatedAt: now,
	}
	if err := invitationStore.Create(ctx, revoked); err != nil {
		t.Fatalf("create revoked invitation: %v", err)
	}
	if err := invitationStore.Revoke(ctx, tenantID, revoked.ID, now); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("revoke non-pending invitation err = %v", err)
	}
	if roleIDs, err := invitationStore.RoleIDs(ctx, first.ID); err != nil || len(roleIDs) != 0 {
		t.Fatalf("invitation role ids = %+v, %v", roleIDs, err)
	}
}
