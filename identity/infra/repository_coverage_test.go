// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Identity PostgreSQL repository coverage tests
// +----------------------------------------------------------------------
package infra

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/darkerjoe/lioniam/identity/domain"
	"github.com/darkerjoe/lioniam/platform/database"
	"github.com/darkerjoe/lioniam/platform/ids"
	"github.com/jackc/pgx/v5/pgxpool"
)

func openIdentityCoveragePool(t *testing.T, ctx context.Context) *pgxpool.Pool {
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

func identityCoverageUser(t *testing.T, now time.Time, status domain.UserStatus) (domain.User, string, string) {
	t.Helper()
	id := ids.MustNew()
	email := "identity-coverage-" + id + "@example.com"
	user, err := domain.NewUser(domain.NewUserParams{
		ID: id, Email: email, DisplayName: "Identity Coverage", Status: status,
		Locale: "en-US", Timezone: "Asia/Shanghai", CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("new user: %v", err)
	}
	return user, id, email
}

func TestIdentityUserStoreCoverage(t *testing.T) {
	ctx := context.Background()
	pool := openIdentityCoveragePool(t, ctx)
	now := time.Now().UTC().Truncate(time.Second)
	store := NewUserStore(pool)

	user, userID, email := identityCoverageUser(t, now, domain.UserActive)
	if err := store.Create(ctx, user); err != nil {
		t.Fatalf("create user: %v", err)
	}
	if got, err := store.FindByID(ctx, userID); err != nil || got.Email() != email || got.Locale() != "en-US" {
		t.Fatalf("find by id = %+v, %v", got, err)
	}
	if got, err := store.FindByEmail(ctx, email); err != nil || got.ID() != userID {
		t.Fatalf("find by email = %+v, %v", got, err)
	}
	if users, total, err := store.List(ctx, email, "active", 10, 0); err != nil || total < 1 || len(users) != 1 || users[0].ID() != userID {
		t.Fatalf("list users total=%d len=%d err=%v", total, len(users), err)
	}
	if _, err := store.FindByID(ctx, ids.MustNew()); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("missing user err = %v, want ErrNotFound", err)
	}

	updatedAt := now.Add(time.Minute)
	lastLogin := now.Add(-time.Minute)
	updated, err := domain.NewUser(domain.NewUserParams{
		ID: userID, Email: email, DisplayName: "Updated Identity", Status: domain.UserActive,
		Locale: "en-US", Timezone: "UTC", LastLoginAt: &lastLogin, CreatedAt: now, UpdatedAt: updatedAt,
	})
	if err != nil {
		t.Fatalf("new updated user: %v", err)
	}
	if err := store.Update(ctx, updated); err != nil {
		t.Fatalf("update user: %v", err)
	}
	if got, err := store.FindByID(ctx, userID); err != nil || got.DisplayName() != "Updated Identity" || got.LastLoginAt() == nil {
		t.Fatalf("updated user = %+v, %v", got, err)
	}
	loginAt := now.Add(2 * time.Minute)
	if err := store.UpdateLastLogin(ctx, userID, loginAt); err != nil {
		t.Fatalf("update last login: %v", err)
	}
	if got, err := store.FindByID(ctx, userID); err != nil || got.LastLoginAt() == nil || !got.LastLoginAt().Equal(loginAt) {
		t.Fatalf("last login = %+v, %v", got.LastLoginAt(), err)
	}
}

func TestIdentitySessionStoreCoverage(t *testing.T) {
	ctx := context.Background()
	pool := openIdentityCoveragePool(t, ctx)
	now := time.Now().UTC().Truncate(time.Second)
	user, userID, _ := identityCoverageUser(t, now, domain.UserActive)
	if err := NewUserStore(pool).Create(ctx, user); err != nil {
		t.Fatalf("create user: %v", err)
	}
	store := NewSessionStore(pool)
	tokenHash := "identity-session-" + ids.MustNew()
	session := domain.Session{
		ID: ids.MustNew(), TokenHash: tokenHash, UserID: userID,
		AuthenticatedAt: now, CreatedAt: now, LastSeenAt: now,
		IdleExpiresAt: now.Add(time.Hour), AbsoluteExpiresAt: now.Add(24 * time.Hour),
		IP: "127.0.0.1", UserAgent: "coverage-test",
	}
	if err := store.Create(ctx, session); err != nil {
		t.Fatalf("create session: %v", err)
	}
	got, err := store.FindActiveByTokenHash(ctx, tokenHash, now)
	if err != nil || got.ID != session.ID || got.UserID != userID || got.IP == "" {
		t.Fatalf("find session = %+v, %v", got, err)
	}
	lastSeen := now.Add(2 * time.Minute)
	if err := store.Touch(ctx, session.ID, lastSeen, now.Add(2*time.Hour)); err != nil {
		t.Fatalf("touch session: %v", err)
	}
	if got, err := store.FindActiveByTokenHash(ctx, tokenHash, lastSeen); err != nil || !got.LastSeenAt.Equal(lastSeen) {
		t.Fatalf("touched session = %+v, %v", got, err)
	}
	if err := store.Revoke(ctx, session.ID, "logout", now.Add(3*time.Minute)); err != nil {
		t.Fatalf("revoke session: %v", err)
	}
	if _, err := store.FindActiveByTokenHash(ctx, tokenHash, now); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("revoked session err = %v, want ErrNotFound", err)
	}

	secondHash := "identity-session-" + ids.MustNew()
	if err := store.Create(ctx, domain.Session{
		ID: ids.MustNew(), TokenHash: secondHash, UserID: userID,
		AuthenticatedAt: now, CreatedAt: now, LastSeenAt: now,
		IdleExpiresAt: now.Add(time.Hour), AbsoluteExpiresAt: now.Add(24 * time.Hour),
	}); err != nil {
		t.Fatalf("create second session: %v", err)
	}
	if err := store.RevokeByUserID(ctx, userID, "password_reset", now.Add(4*time.Minute)); err != nil {
		t.Fatalf("revoke user sessions: %v", err)
	}
	if _, err := store.FindActiveByTokenHash(ctx, secondHash, now); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("revoked user session err = %v, want ErrNotFound", err)
	}
}

func TestIdentityCredentialStoreCoverage(t *testing.T) {
	ctx := context.Background()
	pool := openIdentityCoveragePool(t, ctx)
	now := time.Now().UTC().Truncate(time.Second)
	user, userID, _ := identityCoverageUser(t, now, domain.UserActive)
	if err := NewUserStore(pool).Create(ctx, user); err != nil {
		t.Fatalf("create user: %v", err)
	}
	store := NewCredentialStore(pool)
	credential := domain.Credential{
		ID: ids.MustNew(), UserID: userID, Type: "password", SecretHash: "hash-one",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}
	if err := store.Upsert(ctx, credential); err != nil {
		t.Fatalf("upsert credential: %v", err)
	}
	if got, err := store.FindByUserID(ctx, userID, "password"); err != nil || got.SecretHash != "hash-one" || got.Status != "active" {
		t.Fatalf("find credential = %+v, %v", got, err)
	}
	credential.SecretHash = "hash-two"
	credential.UpdatedAt = now.Add(time.Minute)
	if err := store.Upsert(ctx, credential); err != nil {
		t.Fatalf("upsert updated credential: %v", err)
	}
	if got, err := store.FindByUserID(ctx, userID, "password"); err != nil || got.SecretHash != "hash-two" {
		t.Fatalf("updated credential = %+v, %v", got, err)
	}
	if _, err := store.FindByUserID(ctx, ids.MustNew(), "password"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("missing credential err = %v, want ErrNotFound", err)
	}
}

func TestIdentityRegistrationAndTokenStoreCoverage(t *testing.T) {
	ctx := context.Background()
	pool := openIdentityCoveragePool(t, ctx)
	now := time.Now().UTC().Truncate(time.Second)
	registrations := NewRegistrationStore(pool)
	requestID := ids.MustNew()
	email := "identity-registration-" + requestID + "@example.com"
	request := domain.RegistrationRequest{
		ID: requestID, Email: email, DisplayName: "Registration Coverage",
		Status: domain.RegistrationPendingEmailVerification, CreatedAt: now, UpdatedAt: now,
	}
	if err := registrations.Create(ctx, request); err != nil {
		t.Fatalf("create registration: %v", err)
	}
	if got, err := registrations.FindByID(ctx, requestID); err != nil || got.Email != email || got.Status != domain.RegistrationPendingEmailVerification {
		t.Fatalf("find registration = %+v, %v", got, err)
	}
	if _, err := registrations.FindPendingReviewByEmail(ctx, email); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("pending review lookup err = %v, want ErrNotFound", err)
	}
	if got, err := registrations.FindLatestOpenByEmail(ctx, email); err != nil || got.ID != requestID {
		t.Fatalf("latest open registration = %+v, %v", got, err)
	}
	request.Status = domain.RegistrationPendingReview
	request.UpdatedAt = now.Add(time.Minute)
	if err := registrations.Update(ctx, request); err != nil {
		t.Fatalf("update registration: %v", err)
	}
	if got, err := registrations.FindPendingReviewByEmail(ctx, email); err != nil || got.ID != requestID {
		t.Fatalf("pending review registration = %+v, %v", got, err)
	}
	if items, total, err := registrations.List(ctx, string(domain.RegistrationPendingReview), "", 10, 0); err != nil || total < 1 || len(items) == 0 {
		t.Fatalf("list registrations total=%d len=%d err=%v", total, len(items), err)
	}
	request.Status = domain.RegistrationCompleted
	request.UpdatedAt = now.Add(2 * time.Minute)
	if err := registrations.Update(ctx, request); err != nil {
		t.Fatalf("complete registration: %v", err)
	}
	if _, err := registrations.FindLatestOpenByEmail(ctx, email); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("completed latest registration err = %v, want ErrNotFound", err)
	}

	tokens := NewTokenStore(pool)
	first := domain.OneTimeToken{
		ID: ids.MustNew(), Purpose: domain.TokenEmailVerification,
		TokenHash: "identity-token-" + ids.MustNew(), SubjectType: domain.SubjectRegistrationRequest,
		SubjectID: requestID, CreatedAt: now, ExpiresAt: now.Add(time.Hour),
		Metadata: []byte(`{"source":"coverage"}`),
	}
	if err := tokens.Create(ctx, first); err != nil {
		t.Fatalf("create token: %v", err)
	}
	consumed, err := tokens.Consume(ctx, first.TokenHash, domain.TokenEmailVerification, now)
	if err != nil || consumed.SubjectID != requestID || string(consumed.Metadata) != `{"source": "coverage"}` && string(consumed.Metadata) != `{"source":"coverage"}` {
		t.Fatalf("consumed token = %+v, %v", consumed, err)
	}
	if _, err := tokens.Consume(ctx, first.TokenHash, domain.TokenEmailVerification, now); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("consumed token err = %v, want ErrNotFound", err)
	}
	second := domain.OneTimeToken{
		ID: ids.MustNew(), Purpose: domain.TokenPasswordReset,
		TokenHash: "identity-token-" + ids.MustNew(), SubjectType: domain.SubjectUser,
		SubjectID: ids.MustNew(), CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}
	if err := tokens.Create(ctx, second); err != nil {
		t.Fatalf("create second token: %v", err)
	}
	if err := tokens.InvalidateBySubject(ctx, second.SubjectType, second.SubjectID, second.Purpose, now.Add(time.Minute)); err != nil {
		t.Fatalf("invalidate tokens: %v", err)
	}
	if _, err := tokens.Consume(ctx, second.TokenHash, second.Purpose, now); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("invalidated token err = %v, want ErrNotFound", err)
	}
}
