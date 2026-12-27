// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM bootstrap/signingkey_integration_test
// +----------------------------------------------------------------------
package bootstrap

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	oauthservice "github.com/darkerjoe/lioniam/oauth/service"
	"github.com/darkerjoe/lioniam/platform/config"
	"github.com/darkerjoe/lioniam/platform/ids"
	"github.com/golang-jwt/jwt/v5"
)

func TestSigningKeyRotationIntegration(t *testing.T) {
	dsn := os.Getenv("LIONIAM_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("LIONIAM_TEST_DB_DSN is not set")
	}
	fallbackPath := writeTestSigningKey(t)
	firstPath := writeTestSigningKey(t)
	secondPath := writeTestSigningKey(t)
	cfg := config.Config{
		Env: "development", HTTPAddr: "127.0.0.1:0", PublicURL: "http://issuer.test",
		APIAudience: "lioniam-api", AuthUIBaseURL: "http://127.0.0.1:5182/auth",
		DBDSN: dsn, DBMaxConns: 10, DBConnectTTL: 5 * time.Second,
		CookieSecure: false, SessionIdleTTL: 30 * time.Minute, SessionAbsoluteTTL: 12 * time.Hour,
		AuthCodeTTL: time.Minute, AccessTokenTTL: 10 * time.Minute, RefreshTokenTTL: 24 * time.Hour,
		SigningKeyProvider: "file", SigningKeyFile: fallbackPath, SigningKeyKID: "fallback-" + ids.MustNew(), SigningKeyAlg: "RS256",
		AppSecretPepper:  "test-pepper",
		LoginMaxFailures: 5, LoginWindow: 15 * time.Minute,
		RegisterMaxAttempts: 5, RegisterWindow: 15 * time.Minute,
		ResetMaxAttempts: 5, ResetWindow: 15 * time.Minute,
		InvitationMaxAttempts: 20, InvitationWindow: 15 * time.Minute,
	}
	ctx := context.Background()
	app, err := New(ctx, cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("bootstrap.New: %v", err)
	}
	t.Cleanup(func() { app.Close() })
	if app.SigningKeyManager == nil {
		t.Fatal("signing key manager is nil")
	}
	suffix := ids.MustNew()
	kid1 := "rotation-1-" + suffix
	kid2 := "rotation-2-" + suffix
	t.Cleanup(func() {
		for _, kid := range []string{kid1, kid2} {
			_, _ = app.DB.Exec(context.Background(), `DELETE FROM signing_keys WHERE kid = $1`, kid)
		}
	})
	if _, err := app.SigningKeyManager.Register(ctx, oauthservice.RegisterSigningKeyInput{KID: kid1, Alg: "RS256", KeyRef: firstPath}); err != nil {
		t.Fatalf("register first key: %v", err)
	}
	if _, err := app.SigningKeyManager.Register(ctx, oauthservice.RegisterSigningKeyInput{KID: kid2, Alg: "RS256", KeyRef: secondPath}); err != nil {
		t.Fatalf("register second key: %v", err)
	}
	if err := app.SigningKeyManager.Activate(ctx, kid1); err != nil {
		t.Fatalf("activate first key: %v", err)
	}
	if err := app.SigningKeyManager.Activate(ctx, kid2); err != nil {
		t.Fatalf("activate second key: %v", err)
	}
	if _, err := app.SigningKey.Find(ctx, kid1); err != nil {
		t.Fatalf("find first active key: %v", err)
	}

	raw, err := app.Signer.Sign(ctx, jwt.MapClaims{"sub": "rotation-test", "exp": time.Now().Add(time.Minute).Unix()})
	if err != nil {
		t.Fatalf("sign with rotated keys: %v", err)
	}
	parsed, _, err := jwt.NewParser().ParseUnverified(raw, jwt.MapClaims{})
	if err != nil {
		t.Fatalf("parse signed token: %v", err)
	}
	if parsed.Header["kid"] != kid2 {
		t.Fatalf("signed token kid = %v, want %s", parsed.Header["kid"], kid2)
	}

	server := httptest.NewServer(app.Handler)
	defer server.Close()
	response, err := http.Get(server.URL + "/oauth2/jwks")
	if err != nil || response.StatusCode != http.StatusOK {
		t.Fatalf("jwks: %v status=%v", err, response.StatusCode)
	}
	defer response.Body.Close()
	var body struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := json.NewDecoder(response.Body).Decode(&body); err != nil {
		t.Fatalf("decode jwks: %v", err)
	}
	kids := map[string]bool{}
	for _, key := range body.Keys {
		if kid, ok := key["kid"].(string); ok {
			kids[kid] = true
		}
	}
	if !kids[kid1] || !kids[kid2] {
		t.Fatalf("jwks should contain both active keys, got %+v", kids)
	}

	if err := app.SigningKeyManager.Retire(ctx, kid1); err != nil {
		t.Fatalf("retire first key: %v", err)
	}
	if _, err := app.SigningKey.Find(ctx, kid1); err == nil {
		t.Fatal("retired key should no longer be found for verification")
	}
	if _, err := app.SigningKey.Find(ctx, kid2); err != nil {
		t.Fatalf("remaining active key should be found: %v", err)
	}
}
