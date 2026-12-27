// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM identity/infra/integration_test
// +----------------------------------------------------------------------
package infra

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/darkerjoe/lioniam/identity/domain"
	"github.com/darkerjoe/lioniam/platform/database"
	"github.com/darkerjoe/lioniam/platform/ids"
)

func TestRepositoryRoundTrip(t *testing.T) {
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
	suffix := ids.MustNew()
	email := fmt.Sprintf("repo-test-%s@example.com", suffix)
	userID := ids.MustNew()
	requestID := ids.MustNew()

	users := NewUserStore(pool)
	user, err := domain.NewUser(domain.NewUserParams{
		ID: userID, Email: email, DisplayName: "Repo Test", Status: domain.UserPending,
		CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("new user: %v", err)
	}
	if err := users.Create(ctx, user); err != nil {
		t.Fatalf("create user: %v", err)
	}
	got, err := users.FindByEmail(ctx, email)
	if err != nil {
		t.Fatalf("find user: %v", err)
	}
	if got.ID() != userID || got.Status() != domain.UserPending {
		t.Fatalf("unexpected user: %+v", got)
	}
	if got.EmailVerifiedAt() != nil {
		t.Fatalf("expected nil email_verified_at, got %v", got.EmailVerifiedAt())
	}

	registrations := NewRegistrationStore(pool)
	request := domain.RegistrationRequest{
		ID: requestID, Email: email, DisplayName: "Repo Test", Status: domain.RegistrationPendingEmailVerification,
		CreatedAt: now, UpdatedAt: now,
	}
	if err := registrations.Create(ctx, request); err != nil {
		t.Fatalf("create registration: %v", err)
	}
	gotRequest, err := registrations.FindByID(ctx, requestID)
	if err != nil {
		t.Fatalf("find registration: %v", err)
	}
	if gotRequest.Status != domain.RegistrationPendingEmailVerification {
		t.Fatalf("unexpected registration: %+v", gotRequest)
	}

	tokens := NewTokenStore(pool)
	token := domain.OneTimeToken{
		ID:      ids.MustNew(),
		Purpose: domain.TokenEmailVerification, TokenHash: "repo-token-hash-" + ids.MustNew(),
		SubjectType: domain.SubjectRegistrationRequest, SubjectID: requestID,
		CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}
	if err := tokens.Create(ctx, token); err != nil {
		t.Fatalf("create token: %v", err)
	}
	consumed, err := tokens.Consume(ctx, token.TokenHash, domain.TokenEmailVerification, now)
	if err != nil {
		t.Fatalf("consume token: %v", err)
	}
	if consumed.SubjectID != requestID || consumed.Purpose != domain.TokenEmailVerification {
		t.Fatalf("unexpected token: %+v", consumed)
	}
}
