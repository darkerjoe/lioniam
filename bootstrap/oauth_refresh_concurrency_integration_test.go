// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM bootstrap/oauth_refresh_concurrency_integration_test
// +----------------------------------------------------------------------
package bootstrap

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"sync"
	"testing"
	"time"

	applicationdomain "github.com/darkerjoe/lioniam/application/domain"
	applicationservice "github.com/darkerjoe/lioniam/application/service"
	identityservice "github.com/darkerjoe/lioniam/identity/service"
	"github.com/darkerjoe/lioniam/platform/config"
	"github.com/darkerjoe/lioniam/platform/crypto"
	"github.com/darkerjoe/lioniam/platform/ids"
)

// TestOAuthRefreshConcurrencyIntegration 验证同一 refresh token 被并发兑换时
// 仅一个请求成功，其余请求得到 invalid_grant；这是 M5 性能/稳定性目标中的
// 并发刷新场景。
func TestOAuthRefreshConcurrencyIntegration(t *testing.T) {
	dsn := os.Getenv("LIONIAM_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("LIONIAM_TEST_DB_DSN is not set")
	}
	keyPath := writeTestSigningKey(t)
	cfg := config.Config{
		Env: "development", HTTPAddr: "127.0.0.1:0", PublicURL: "http://issuer.test",
		APIAudience: "lioniam-api", AuthUIBaseURL: "http://127.0.0.1:5182/auth",
		DBDSN: dsn, DBMaxConns: 10, DBConnectTTL: 5 * time.Second,
		CookieSecure: false, SessionIdleTTL: 30 * time.Minute, SessionAbsoluteTTL: 12 * time.Hour,
		AuthCodeTTL: time.Minute, AccessTokenTTL: 10 * time.Minute, RefreshTokenTTL: 24 * time.Hour,
		SigningKeyProvider: "file", SigningKeyFile: keyPath, SigningKeyKID: "refresh-concurrency", SigningKeyAlg: "RS256",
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
	defer app.Close()

	suffix := ids.MustNew()
	email := "refresh-concurrency-" + suffix + "@example.com"
	if _, err := app.Authn.BootstrapPasswordUser(ctx, email, "Refresh Concurrency", "valid password 123"); err != nil {
		t.Fatalf("BootstrapActiveUser: %v", err)
	}
	login, err := app.Authn.LoginPassword(ctx, identityservice.PasswordLoginInput{Identifier: email, Password: "valid password 123", IP: "127.0.0.1"})
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	redirectURI := "https://client.example.com/callback"
	client, _, err := app.Apps.Create(ctx, applicationservice.CreateInput{
		Name: "Refresh Concurrency", Slug: "refresh-concurrency-" + suffix, ClientType: applicationdomain.ClientPublic,
		TokenEndpointAuthMethod: applicationdomain.AuthMethodNone,
		AllowedGrantTypes:       []string{"authorization_code", "refresh_token"},
		RedirectURIs:            []string{redirectURI},
		AllowedScopes:           []string{"openid", "profile", "offline_access"},
	})
	if err != nil {
		t.Fatalf("create public app: %v", err)
	}
	server := httptest.NewServer(app.Handler)
	defer server.Close()
	clientHTTP := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	verifier := "refresh-concurrency-verifier-0123456789abcdefghijklmnopqrstuvwxyz"
	authParams := url.Values{
		"response_type": {"code"}, "client_id": {client.AppID()}, "redirect_uri": {redirectURI},
		"scope": {"openid profile offline_access"}, "state": {"refresh-state"}, "nonce": {"refresh-nonce"},
		"code_challenge": {crypto.PKCEChallengeS256(verifier)}, "code_challenge_method": {"S256"},
	}
	code, _ := authorizeCode(t, server.URL, clientHTTP, authParams, login.SessionToken)
	initialForm := url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirectURI},
		"client_id": {client.AppID()}, "code_verifier": {verifier},
	}
	initial := postToken(t, clientHTTP, server.URL, initialForm)
	if initial.RefreshToken == "" {
		t.Fatal("initial token response has no refresh token")
	}

	const workers = 4
	type result struct {
		status int
		code   string
	}
	results := make(chan result, workers)
	refreshForm := url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {initial.RefreshToken}, "client_id": {client.AppID()},
	}
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			response, err := http.PostForm(server.URL+"/oauth2/token", refreshForm)
			if err != nil {
				results <- result{status: 0, code: err.Error()}
				return
			}
			defer response.Body.Close()
			var body struct {
				Error string `json:"error"`
			}
			_ = json.NewDecoder(response.Body).Decode(&body)
			results <- result{status: response.StatusCode, code: body.Error}
		}()
	}
	wg.Wait()
	close(results)

	successes := 0
	invalidGrants := 0
	for result := range results {
		switch {
		case result.status == http.StatusOK:
			successes++
		case result.status == http.StatusBadRequest && result.code == "invalid_grant":
			invalidGrants++
		default:
			t.Errorf("unexpected concurrent refresh result: status=%d error=%q", result.status, result.code)
		}
	}
	if successes != 1 || invalidGrants != workers-1 {
		t.Fatalf("concurrent refresh successes=%d invalid_grant=%d, want 1/%d", successes, invalidGrants, workers-1)
	}
}
