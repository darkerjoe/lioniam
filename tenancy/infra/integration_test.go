// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM tenancy/infra/integration_test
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
	"github.com/darkerjoe/lioniam/tenancy/domain"
)

func TestTenancyRepositoryRoundTrip(t *testing.T) {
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
	userID := ids.MustNew()
	slug := "repo-test-" + tenantID
	users := identityinfra.NewUserStore(pool)
	userRecord, err := identitydomain.NewUser(identitydomain.NewUserParams{
		ID: userID, Email: slug + "-user@example.com", DisplayName: "Repo User",
		Status: identitydomain.UserActive, CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("new user: %v", err)
	}
	if err := users.Create(ctx, userRecord); err != nil {
		t.Fatalf("create user: %v", err)
	}

	tenantStore := NewTenantStore(pool)
	tenant, err := domain.NewTenant(domain.NewTenantParams{
		ID: tenantID, Name: "Repo Tenant", Slug: slug, Status: domain.TenantActive,
		CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("new tenant: %v", err)
	}
	if err := tenantStore.Create(ctx, tenant); err != nil {
		t.Fatalf("create tenant: %v", err)
	}
	if got, err := tenantStore.FindBySlug(ctx, slug); err != nil || got.ID() != tenantID {
		t.Fatalf("find tenant = %+v, %v", got, err)
	}

	invitationStore := NewInvitationStore(pool)
	email := slug + "@example.com"
	invitation := domain.Invitation{
		ID: ids.MustNew(), TenantID: tenantID, Email: email, TokenHash: "hash-" + ids.MustNew(),
		Status: domain.InvitationPending, ExpiresAt: now.Add(time.Hour), CreatedAt: now,
	}
	if err := invitationStore.Create(ctx, invitation); err != nil {
		t.Fatalf("create invitation: %v", err)
	}
	if got, err := invitationStore.FindPendingByTokenHash(ctx, invitation.TokenHash, now); err != nil || got.ID != invitation.ID {
		t.Fatalf("find invitation = %+v, %v", got, err)
	}
	if err := invitationStore.Accept(ctx, invitation.ID, userID, now); err != nil {
		t.Fatalf("accept invitation: %v", err)
	}
	if _, err := invitationStore.FindPendingByTokenHash(ctx, invitation.TokenHash, now); err == nil {
		t.Fatal("accepted invitation should not be pending")
	}

	membershipStore := NewMembershipStore(pool)
	if err := membershipStore.Create(ctx, domain.Membership{
		ID: ids.MustNew(), TenantID: tenantID, UserID: userID, Status: domain.MembershipActive,
		IsHome: true, JoinedAt: &now, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("create membership: %v", err)
	}
	has, err := membershipStore.HasActiveMembership(ctx, userID)
	if err != nil || !has {
		t.Fatalf("HasActiveMembership = %v, %v", has, err)
	}
	if got, err := membershipStore.FindByTenantUser(ctx, tenantID, userID); err != nil || got.UserID != userID {
		t.Fatalf("find membership = %+v, %v", got, err)
	}
}
