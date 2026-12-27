// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: OAuth PostgreSQL repository coverage tests
// +----------------------------------------------------------------------
package infra

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	identitydomain "github.com/darkerjoe/lioniam/identity/domain"
	identityinfra "github.com/darkerjoe/lioniam/identity/infra"
	"github.com/darkerjoe/lioniam/oauth/domain"
	"github.com/darkerjoe/lioniam/platform/database"
	"github.com/darkerjoe/lioniam/platform/ids"
	"github.com/jackc/pgx/v5/pgxpool"
)

func openOAuthCoveragePool(t *testing.T, ctx context.Context) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv("LIONIAM_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("LIONIAM_TEST_DB_DSN is not set")
	}
	base, err := database.Open(ctx, dsn, database.Options{ConnectTimeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	t.Cleanup(base.Close)
	schema := "oauth_cov_" + strings.ReplaceAll(ids.MustNew(), "-", "")
	if _, err := base.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatalf("create schema: %v", err)
	}
	t.Cleanup(func() {
		_, _ = base.Exec(context.Background(), "DROP SCHEMA "+schema+" CASCADE")
	})
	separator := "?"
	if strings.Contains(dsn, "?") {
		separator = "&"
	}
	scopedDSN := dsn + separator + "options=-csearch_path%3D" + url.QueryEscape(schema)
	pool, err := database.Open(ctx, scopedDSN, database.Options{ConnectTimeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("open isolated schema: %v", err)
	}
	t.Cleanup(pool.Close)
	if _, err := database.MigrateUp(ctx, pool, filepath.Join("..", "..", "ops", "migrations", "postgres")); err != nil {
		t.Fatalf("migrate isolated schema: %v", err)
	}
	return pool
}

func oauthCoverageFixtures(t *testing.T, ctx context.Context, pool *pgxpool.Pool, now time.Time) (string, string, string) {
	t.Helper()
	userID := ids.MustNew()
	user, err := identitydomain.NewUser(identitydomain.NewUserParams{
		ID: userID, Email: "oauth-coverage-" + userID + "@example.com", DisplayName: "OAuth Coverage",
		Status: identitydomain.UserActive, CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("new user: %v", err)
	}
	if err := identityinfra.NewUserStore(pool).Create(ctx, user); err != nil {
		t.Fatalf("create user: %v", err)
	}
	appID := ids.MustNew()
	if _, err := database.Conn(ctx, pool).Exec(ctx, `INSERT INTO applications (
		app_id, slug, name, status, is_system, client_type, token_endpoint_auth_method,
		allowed_grant_types, redirect_uris, allowed_scopes, branding
	) VALUES ($1::uuid, $2, 'OAuth Coverage', 'active', FALSE, 'confidential', 'client_secret_basic',
		ARRAY['authorization_code', 'refresh_token'], ARRAY['https://oauth.example.com/callback'],
		ARRAY['openid', 'offline_access'], '{}'::jsonb)`, appID, "oauth-coverage-"+appID); err != nil {
		t.Fatalf("create application: %v", err)
	}
	sessionID := ids.MustNew()
	if _, err := database.Conn(ctx, pool).Exec(ctx, `INSERT INTO sessions (
		id, token_hash, user_id, authenticated_at, created_at, last_seen_at, idle_expires_at, absolute_expires_at
	) VALUES ($1::uuid, $2, $3::uuid, $4, $4, $4, $5, $6)`,
		sessionID, "oauth-coverage-session-"+sessionID, userID, now, now.Add(time.Hour), now.Add(24*time.Hour)); err != nil {
		t.Fatalf("create session: %v", err)
	}
	return appID, userID, sessionID
}

func TestOAuthAuthorizeAndCodeStoreCoverage(t *testing.T) {
	ctx := context.Background()
	pool := openOAuthCoveragePool(t, ctx)
	now := time.Now().UTC().Truncate(time.Second)
	appID, userID, sessionID := oauthCoverageFixtures(t, ctx, pool, now)

	authorizeStore := NewAuthorizeStore(pool)
	requestID := ids.MustNew()
	request := domain.AuthorizeRequest{
		ID: requestID, AppID: appID, RedirectURI: "https://oauth.example.com/callback",
		Scope: "openid offline_access", State: "state", Nonce: "nonce", Claims: `{"id_token":{"name":{"essential":true}}}`,
		CodeChallenge: "challenge", CodeChallengeMethod: "S256", Status: domain.AuthorizePendingLogin,
		CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}
	if err := authorizeStore.Create(ctx, request); err != nil {
		t.Fatalf("create authorize request: %v", err)
	}
	found, err := authorizeStore.FindByID(ctx, requestID)
	if err != nil || found.AppID != appID || found.State != "state" || found.Claims == "" {
		t.Fatalf("find authorize request = %+v, %v", found, err)
	}
	completedAt := now.Add(time.Minute)
	request.UserID = userID
	request.SessionID = sessionID
	request.Status = domain.AuthorizeCompleted
	request.CompletedAt = &completedAt
	if err := authorizeStore.Update(ctx, request); err != nil {
		t.Fatalf("update authorize request: %v", err)
	}
	if got, err := authorizeStore.FindByID(ctx, requestID); err != nil || got.Status != domain.AuthorizeCompleted || got.UserID != userID || got.CompletedAt == nil {
		t.Fatalf("updated authorize request = %+v, %v", got, err)
	}
	if _, err := authorizeStore.FindByID(ctx, ids.MustNew()); !errors.Is(err, domain.ErrAuthorizeRequestNotFound) {
		t.Fatalf("missing authorize request err = %v", err)
	}
	request.ID = ids.MustNew()
	if err := authorizeStore.Update(ctx, request); !errors.Is(err, domain.ErrAuthorizeRequestNotFound) {
		t.Fatalf("update missing authorize request err = %v", err)
	}

	codeStore := NewCodeStore(pool)
	codeID := ids.MustNew()
	codeHash := "oauth-code-" + codeID
	code := domain.AuthorizationCode{
		ID: codeID, CodeHash: codeHash, AppID: appID, UserID: userID, SessionID: sessionID,
		RedirectURI: "https://oauth.example.com/callback", Scope: "openid offline_access",
		CodeChallenge: "challenge", CodeChallengeMethod: "S256", Nonce: "nonce",
		Claims: `{"userinfo":{"email":{"essential":true}}}`, AuthTime: now, CreatedAt: now, ExpiresAt: now.Add(time.Minute),
	}
	if err := codeStore.Create(ctx, code); err != nil {
		t.Fatalf("create authorization code: %v", err)
	}
	if reused, err := codeStore.IsReused(ctx, codeID); err != nil || reused {
		t.Fatalf("fresh code reused = %v, %v", reused, err)
	}
	if claims, err := codeStore.Claims(ctx, codeID); err != nil || claims != code.Claims {
		t.Fatalf("code claims = %q, %v", claims, err)
	}
	if claims, err := codeStore.Claims(ctx, ids.MustNew()); err != nil || claims != "" {
		t.Fatalf("missing code claims = %q, %v", claims, err)
	}
	consumed, err := codeStore.Consume(ctx, codeHash, now)
	if err != nil || consumed.ID != codeID || consumed.UserID != userID || consumed.SessionID != sessionID || consumed.ConsumedAt == nil {
		t.Fatalf("consumed code = %+v, %v", consumed, err)
	}
	reusedCode, err := codeStore.Consume(ctx, codeHash, now.Add(time.Second))
	if !errors.Is(err, domain.ErrCodeReused) || reusedCode.ID != codeID || reusedCode.ReusedAt == nil {
		t.Fatalf("reused code = %+v, %v", reusedCode, err)
	}
	if reused, err := codeStore.IsReused(ctx, codeID); err != nil || !reused {
		t.Fatalf("reused after consume = %v, %v", reused, err)
	}
	if _, err := codeStore.Consume(ctx, "unknown-code-hash", now); !errors.Is(err, domain.ErrCodeNotFound) {
		t.Fatalf("unknown code err = %v, want ErrCodeNotFound", err)
	}
}

func TestOAuthRefreshStoreCoverage(t *testing.T) {
	ctx := context.Background()
	pool := openOAuthCoveragePool(t, ctx)
	now := time.Now().UTC().Truncate(time.Second)
	appID, userID, sessionID := oauthCoverageFixtures(t, ctx, pool, now)

	codeID := ids.MustNew()
	codeStore := NewCodeStore(pool)
	if err := codeStore.Create(ctx, domain.AuthorizationCode{
		ID: codeID, CodeHash: "oauth-refresh-code-" + codeID, AppID: appID, UserID: userID,
		RedirectURI: "https://oauth.example.com/callback", Scope: "openid", AuthTime: now,
		CreatedAt: now, ExpiresAt: now.Add(time.Minute),
	}); err != nil {
		t.Fatalf("create code for refresh token: %v", err)
	}

	store := NewRefreshStore(pool)
	familyID := ids.MustNew()
	first := domain.RefreshToken{
		ID: ids.MustNew(), TokenHash: "oauth-refresh-" + ids.MustNew(), FamilyID: familyID,
		AppID: appID, UserID: userID, SessionID: sessionID, CodeID: codeID,
		Scope: "openid offline_access", AuthTime: now, CreatedAt: now, ExpiresAt: now.Add(24 * time.Hour),
	}
	if err := store.Create(ctx, first); err != nil {
		t.Fatalf("create refresh token: %v", err)
	}
	got, err := store.FindByHash(ctx, first.TokenHash)
	if err != nil || got.ID != first.ID || got.CodeID != codeID || got.SessionID != sessionID {
		t.Fatalf("find refresh token = %+v, %v", got, err)
	}
	second := first
	second.ID = ids.MustNew()
	second.TokenHash = "oauth-refresh-" + ids.MustNew()
	second.RotatedAt = nil
	second.ReplacedByID = ""
	if err := store.Create(ctx, second); err != nil {
		t.Fatalf("create second refresh token: %v", err)
	}
	if err := store.Rotate(ctx, first.ID, second.ID, now.Add(time.Minute)); err != nil {
		t.Fatalf("rotate refresh token: %v", err)
	}
	rotated, err := store.FindByHash(ctx, first.TokenHash)
	if err != nil || rotated.RotatedAt == nil || rotated.ReplacedByID != second.ID {
		t.Fatalf("rotated refresh token = %+v, %v", rotated, err)
	}
	if err := store.Rotate(ctx, first.ID, second.ID, now.Add(2*time.Minute)); !errors.Is(err, domain.ErrRefreshTokenNotFound) {
		t.Fatalf("second rotate err = %v, want ErrRefreshTokenNotFound", err)
	}
	if err := store.RevokeFamily(ctx, familyID, "reuse_detected", now.Add(3*time.Minute)); err != nil {
		t.Fatalf("revoke family: %v", err)
	}
	if got, err := store.FindByHash(ctx, second.TokenHash); err != nil || got.RevokedAt == nil || got.RevokeReason != "reuse_detected" {
		t.Fatalf("revoked family token = %+v, %v", got, err)
	}

	bySession := first
	bySession.ID = ids.MustNew()
	bySession.TokenHash = "oauth-refresh-" + ids.MustNew()
	bySession.FamilyID = ids.MustNew()
	bySession.CodeID = ""
	if err := store.Create(ctx, bySession); err != nil {
		t.Fatalf("create session refresh token: %v", err)
	}
	if err := store.RevokeBySessionID(ctx, sessionID, "logout", now.Add(4*time.Minute)); err != nil {
		t.Fatalf("revoke by session: %v", err)
	}
	if got, err := store.FindByHash(ctx, bySession.TokenHash); err != nil || got.RevokedAt == nil || got.RevokeReason != "logout" {
		t.Fatalf("session-revoked token = %+v, %v", got, err)
	}

	byCode := first
	byCode.ID = ids.MustNew()
	byCode.TokenHash = "oauth-refresh-" + ids.MustNew()
	byCode.FamilyID = ids.MustNew()
	byCode.SessionID = ""
	if err := store.Create(ctx, byCode); err != nil {
		t.Fatalf("create code refresh token: %v", err)
	}
	if err := store.RevokeByCodeID(ctx, codeID, "code_reuse", now.Add(5*time.Minute)); err != nil {
		t.Fatalf("revoke by code: %v", err)
	}
	if got, err := store.FindByHash(ctx, byCode.TokenHash); err != nil || got.RevokedAt == nil || got.RevokeReason != "code_reuse" {
		t.Fatalf("code-revoked token = %+v, %v", got, err)
	}

	byUser := first
	byUser.ID = ids.MustNew()
	byUser.TokenHash = "oauth-refresh-" + ids.MustNew()
	byUser.FamilyID = ids.MustNew()
	byUser.SessionID = ""
	byUser.CodeID = ""
	if err := store.Create(ctx, byUser); err != nil {
		t.Fatalf("create user refresh token: %v", err)
	}
	if err := store.RevokeByUserID(ctx, userID, "account_disabled", now.Add(6*time.Minute)); err != nil {
		t.Fatalf("revoke by user: %v", err)
	}
	if got, err := store.FindByHash(ctx, byUser.TokenHash); err != nil || got.RevokedAt == nil || got.RevokeReason != "account_disabled" {
		t.Fatalf("user-revoked token = %+v, %v", got, err)
	}
	if _, err := store.FindByHash(ctx, "unknown-refresh-hash"); !errors.Is(err, domain.ErrRefreshTokenNotFound) {
		t.Fatalf("unknown refresh token err = %v", err)
	}
}

func writeOAuthCoverageSigningKey(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate signing key: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal signing key: %v", err)
	}
	path := filepath.Join(t.TempDir(), "signing-key.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write signing key: %v", err)
	}
	return path
}

func TestOAuthSigningKeyStoreAndProviderCoverage(t *testing.T) {
	ctx := context.Background()
	pool := openOAuthCoveragePool(t, ctx)
	now := time.Now().UTC().Truncate(time.Second)
	store := NewSigningKeyStore(pool)
	keyPath := writeOAuthCoverageSigningKey(t)
	kid := "oauth-coverage-" + ids.MustNew()
	keyID := ids.MustNew()
	key := domain.SigningKey{
		ID: keyID, KID: kid, Alg: "ES256", KeyRef: keyPath, PublicJWK: []byte(`{}`),
		Status: domain.SigningKeyNext, CreatedAt: now,
	}
	if err := store.Create(ctx, key); err != nil {
		t.Fatalf("create signing key: %v", err)
	}
	t.Cleanup(func() {
		_, _ = database.Conn(ctx, pool).Exec(ctx, `DELETE FROM signing_keys WHERE kid = $1`, kid)
	})
	if err := store.Create(ctx, key); !errors.Is(err, domain.ErrSigningKeyExists) {
		t.Fatalf("duplicate signing key err = %v, want ErrSigningKeyExists", err)
	}
	if got, err := store.FindByKID(ctx, kid); err != nil || got.ID != keyID || got.Status != domain.SigningKeyNext {
		t.Fatalf("find signing key = %+v, %v", got, err)
	}
	if keys, err := store.List(ctx); err != nil || len(keys) == 0 {
		t.Fatalf("list signing keys = %d, %v", len(keys), err)
	}
	if active, err := store.Active(ctx); err != nil {
		t.Fatalf("list active signing keys: %v", err)
	} else {
		for _, item := range active {
			if item.KID == kid {
				t.Fatalf("next signing key appeared in active list: %+v", item)
			}
		}
	}
	before, err := store.Count(ctx)
	if err != nil {
		t.Fatalf("count signing keys: %v", err)
	}
	if err := store.Activate(ctx, kid, now.Add(time.Minute)); err != nil {
		t.Fatalf("activate signing key: %v", err)
	}
	if active, err := store.Active(ctx); err != nil {
		t.Fatalf("list active signing keys: %v", err)
	} else {
		found := false
		for _, item := range active {
			if item.KID == kid {
				found = true
			}
		}
		if !found {
			t.Fatalf("activated signing key missing from active list: %+v", active)
		}
	}
	if after, err := store.Count(ctx); err != nil || after != before {
		t.Fatalf("count after activation = %d, %v", after, err)
	}
	provider := NewSigningKeyProvider(store, nil)
	if got, err := provider.Find(ctx, kid); err != nil || got.KID != kid || got.Algorithm != "ES256" || got.Signer == nil {
		t.Fatalf("provider find = %+v, %v", got, err)
	}
	if _, err := provider.Find(ctx, "missing-signing-key"); !errors.Is(err, domain.ErrSigningKeyNotFound) {
		t.Fatalf("provider missing key err = %v", err)
	}
	if keys, err := provider.Keys(ctx); err != nil {
		t.Fatalf("provider keys: %v", err)
	} else {
		found := false
		for _, item := range keys {
			if item.KID == kid {
				found = true
			}
		}
		if !found {
			t.Fatalf("provider keys missing active key: %+v", keys)
		}
	}
	if err := store.Retire(ctx, kid, now.Add(2*time.Minute)); err != nil {
		t.Fatalf("retire signing key: %v", err)
	}
	if _, err := provider.Find(ctx, kid); !errors.Is(err, domain.ErrSigningKeyUnavailable) {
		t.Fatalf("retired provider key err = %v", err)
	}
	if err := store.Activate(ctx, "missing-signing-key", now); !errors.Is(err, domain.ErrSigningKeyNotFound) {
		t.Fatalf("activate missing key err = %v", err)
	}
	if err := store.Retire(ctx, "missing-signing-key", now); !errors.Is(err, domain.ErrSigningKeyNotFound) {
		t.Fatalf("retire missing key err = %v", err)
	}
}
