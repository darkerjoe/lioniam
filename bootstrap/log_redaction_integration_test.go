// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM bootstrap/log_redaction_integration_test
// +----------------------------------------------------------------------
package bootstrap

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	applicationdomain "github.com/darkerjoe/lioniam/application/domain"
	applicationservice "github.com/darkerjoe/lioniam/application/service"
	identityservice "github.com/darkerjoe/lioniam/identity/service"
	oauthservice "github.com/darkerjoe/lioniam/oauth/service"
	"github.com/darkerjoe/lioniam/platform/config"
	"github.com/darkerjoe/lioniam/platform/ids"
	"github.com/darkerjoe/lioniam/platform/logging"
)

func TestAccessLogsDoNotLeakSecrets(t *testing.T) {
	dsn := os.Getenv("LIONIAM_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("LIONIAM_TEST_DB_DSN is not set")
	}
	var logs bytes.Buffer
	logger := logging.New(&logs, "debug", "json")
	keyPath := writeTestSigningKey(t)
	cfg := config.Config{
		Env: "development", HTTPAddr: "127.0.0.1:0", PublicURL: "http://issuer.test",
		APIAudience: "lioniam-api", AuthUIBaseURL: "http://127.0.0.1:5182/auth",
		DBDSN: dsn, DBMaxConns: 10, DBConnectTTL: 5 * time.Second,
		CookieSecure: false, SessionIdleTTL: 30 * time.Minute, SessionAbsoluteTTL: 12 * time.Hour,
		AuthCodeTTL: time.Minute, AccessTokenTTL: 10 * time.Minute, RefreshTokenTTL: 24 * time.Hour,
		SigningKeyProvider: "file", SigningKeyFile: keyPath, SigningKeyKID: "log-redaction", SigningKeyAlg: "RS256",
		AppSecretPepper:  "test-pepper",
		LoginMaxFailures: 5, LoginWindow: 15 * time.Minute,
		RegisterMaxAttempts: 5, RegisterWindow: 15 * time.Minute,
		ResetMaxAttempts: 5, ResetWindow: 15 * time.Minute,
		InvitationMaxAttempts: 20, InvitationWindow: 15 * time.Minute,
	}
	ctx := context.Background()
	app, err := New(ctx, cfg, logger)
	if err != nil {
		t.Fatalf("bootstrap.New: %v", err)
	}
	defer app.Close()

	suffix := ids.MustNew()
	email := "log-redaction-" + suffix + "@example.com"
	password := "valid password 123"
	if _, err := app.Authn.BootstrapPasswordUser(ctx, email, "Log Redaction", password); err != nil {
		t.Fatalf("BootstrapActiveUser: %v", err)
	}
	login, err := app.Authn.LoginPassword(ctx, identityservice.PasswordLoginInput{Identifier: email, Password: password, IP: "127.0.0.1"})
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	client, secret, err := app.Apps.Create(ctx, applicationservice.CreateInput{
		Name: "Log Redaction", Slug: "log-redaction-" + suffix, ClientType: applicationdomain.ClientConfidential,
		TokenEndpointAuthMethod: applicationdomain.AuthMethodPost, AllowedGrantTypes: []string{"client_credentials"},
		AllowedScopes: []string{"iam.runtime"},
	})
	if err != nil {
		t.Fatalf("create confidential app: %v", err)
	}
	tokens, err := app.OAuthSvc.Token(ctx, oauthservice.TokenInput{
		GrantType: "client_credentials", ClientID: client.AppID(), ClientSecret: secret,
		ClientAuthMethod: "client_secret_post", Scope: "iam.runtime",
	})
	if err != nil {
		t.Fatalf("issue client credentials token: %v", err)
	}

	server := httptest.NewServer(app.Handler)
	defer server.Close()
	if err := loginOnce(server.URL, email, password); err != nil {
		t.Fatalf("HTTP login: %v", err)
	}
	userInfo, err := http.NewRequest(http.MethodGet, server.URL+"/oauth2/userinfo", nil)
	if err != nil {
		t.Fatalf("build userinfo request: %v", err)
	}
	userInfo.Header.Set("Authorization", "Bearer "+tokens.AccessToken)
	response, err := http.DefaultClient.Do(userInfo)
	if err != nil {
		t.Fatalf("userinfo request: %v", err)
	}
	io.Copy(io.Discard, response.Body)
	response.Body.Close()

	introspect, err := http.PostForm(server.URL+"/oauth2/introspect", url.Values{
		"token": {tokens.AccessToken}, "client_id": {client.AppID()}, "client_secret": {secret},
	})
	if err != nil {
		t.Fatalf("introspect request: %v", err)
	}
	io.Copy(io.Discard, introspect.Body)
	introspect.Body.Close()

	captured := logs.String()
	if !strings.Contains(captured, "http request") {
		t.Fatal("expected access log entries")
	}
	for label, value := range map[string]string{
		"password":      password,
		"session token": login.SessionToken,
		"client secret": secret,
		"access token":  tokens.AccessToken,
	} {
		if value != "" && strings.Contains(captured, value) {
			t.Fatalf("access logs leaked %s", label)
		}
	}
}
