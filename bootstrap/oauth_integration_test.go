package bootstrap

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	applicationdomain "github.com/darkerjoe/lioniam/application/domain"
	applicationservice "github.com/darkerjoe/lioniam/application/service"
	identityservice "github.com/darkerjoe/lioniam/identity/service"
	"github.com/darkerjoe/lioniam/oauth/service"
	"github.com/darkerjoe/lioniam/platform/config"
	"github.com/darkerjoe/lioniam/platform/crypto"
	"github.com/darkerjoe/lioniam/platform/ids"
	"github.com/golang-jwt/jwt/v5"
)

func TestOAuthIntegrationFlows(t *testing.T) {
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
		SigningKeyProvider: "file", SigningKeyFile: keyPath, SigningKeyKID: "test", SigningKeyAlg: "RS256",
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
	email := "oauth-it-" + suffix + "@example.com"
	user, err := app.Auth.BootstrapActiveUser(ctx, email, "OAuth Test", "valid password 123")
	if err != nil {
		t.Fatalf("BootstrapActiveUser: %v", err)
	}
	login, err := app.Auth.Login(ctx, identityservice.LoginInput{Identifier: email, Password: "valid password 123", IP: "127.0.0.1"})
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	redirectURI := "https://client.example.com/callback"
	client, _, err := app.Apps.Create(ctx, applicationservice.CreateInput{
		Name: "OAuth IT", Slug: "oauth-it-" + suffix, ClientType: applicationdomain.ClientPublic,
		TokenEndpointAuthMethod: applicationdomain.AuthMethodNone,
		AllowedGrantTypes:       []string{"authorization_code", "refresh_token"},
		RedirectURIs:            []string{redirectURI}, AllowedScopes: []string{"openid", "profile", "email", "offline_access", "iam.runtime"},
	})
	if err != nil {
		t.Fatalf("create public app: %v", err)
	}
	server := httptest.NewServer(app.Handler)
	defer server.Close()
	clientHTTP := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	verifier := "oauth-it-pkce-verifier-0123456789abcdefghijklmnopqrstuvwxyz"
	challenge := crypto.PKCEChallengeS256(verifier)
	authParams := url.Values{
		"response_type": {"code"}, "client_id": {client.AppID}, "redirect_uri": {redirectURI},
		"scope": {"openid profile email offline_access iam.runtime"}, "state": {"state-it"}, "nonce": {"nonce-it"},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"},
	}

	first, err := clientHTTP.Get(server.URL + "/oauth2/authorize?" + authParams.Encode())
	if err != nil {
		t.Fatalf("initial authorize: %v", err)
	}
	if first.StatusCode != http.StatusFound {
		t.Fatalf("initial authorize status = %d, want 302", first.StatusCode)
	}
	loginLocation, err := url.Parse(first.Header.Get("Location"))
	if err != nil || loginLocation.Path != "/auth/login" || loginLocation.Query().Get("request_id") == "" {
		t.Fatalf("initial authorize location = %q", first.Header.Get("Location"))
	}
	requestID := loginLocation.Query().Get("request_id")

	req, err := http.NewRequest(http.MethodGet, server.URL+"/oauth2/authorize?request_id="+url.QueryEscape(requestID), nil)
	if err != nil {
		t.Fatalf("build resume request: %v", err)
	}
	req.AddCookie(&http.Cookie{Name: "lioniam_session", Value: login.SessionToken})
	resumed, err := clientHTTP.Do(req)
	if err != nil {
		t.Fatalf("resume authorize: %v", err)
	}
	if resumed.StatusCode != http.StatusFound {
		t.Fatalf("resume authorize status = %d, want 302", resumed.StatusCode)
	}
	callback, err := url.Parse(resumed.Header.Get("Location"))
	if err != nil || callback.Query().Get("code") == "" || callback.Query().Get("state") != "state-it" {
		t.Fatalf("callback location = %q", resumed.Header.Get("Location"))
	}
	code := callback.Query().Get("code")

	form := url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirectURI},
		"client_id": {client.AppID}, "code_verifier": {verifier},
	}
	tokens := postToken(t, clientHTTP, server.URL, form)
	if tokens.AccessToken == "" || tokens.IDToken == "" || tokens.RefreshToken == "" || tokens.TokenType != "Bearer" {
		t.Fatalf("unexpected token response: %+v", tokens)
	}
	parsedID, err := jwt.Parse(tokens.IDToken, func(token *jwt.Token) (any, error) {
		return testPublicKey(t, keyPath), nil
	}, jwt.WithValidMethods([]string{"RS256"}))
	if err != nil || !parsedID.Valid {
		t.Fatalf("ID token validation: %v", err)
	}
	idClaims := parsedID.Claims.(jwt.MapClaims)
	if idClaims["sub"] != user.ID || idClaims["aud"] != client.AppID || idClaims["nonce"] != "nonce-it" || idClaims["email"] != email {
		t.Fatalf("unexpected ID token claims: %+v", idClaims)
	}

	refreshForm := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tokens.RefreshToken}, "client_id": {client.AppID}}
	refreshed := postToken(t, clientHTTP, server.URL, refreshForm)
	if refreshed.AccessToken == "" || refreshed.RefreshToken == "" || refreshed.RefreshToken == tokens.RefreshToken {
		t.Fatalf("unexpected refreshed tokens")
	}
	reuse, err := clientHTTP.PostForm(server.URL+"/oauth2/token", refreshForm)
	if err != nil {
		t.Fatalf("refresh reuse request: %v", err)
	}
	defer reuse.Body.Close()
	if reuse.StatusCode != http.StatusBadRequest {
		t.Fatalf("refresh reuse status = %d, want 400", reuse.StatusCode)
	}
	if !tokenErrorIs(t, reuse, "invalid_grant") {
		t.Fatal("refresh reuse should return invalid_grant")
	}

	confidential, secret, err := app.Apps.Create(ctx, applicationservice.CreateInput{
		Name: "OAuth CC", Slug: "oauth-cc-" + suffix, ClientType: applicationdomain.ClientConfidential,
		TokenEndpointAuthMethod: applicationdomain.AuthMethodPost, AllowedGrantTypes: []string{"client_credentials"},
		AllowedScopes: []string{"iam.runtime"},
	})
	if err != nil {
		t.Fatalf("create confidential app: %v", err)
	}
	cc := postToken(t, clientHTTP, server.URL, url.Values{
		"grant_type": {"client_credentials"}, "client_id": {confidential.AppID},
		"client_secret": {secret}, "scope": {"iam.runtime"},
	})
	ccParsed, err := jwt.Parse(cc.AccessToken, func(token *jwt.Token) (any, error) {
		return testPublicKey(t, keyPath), nil
	}, jwt.WithValidMethods([]string{"RS256"}))
	if err != nil || !ccParsed.Valid {
		t.Fatalf("client credentials token validation: %v", err)
	}
	ccClaims := ccParsed.Claims.(jwt.MapClaims)
	if ccClaims["sub"] != confidential.AppID || ccClaims["subject_type"] != "service" || cc.RefreshToken != "" || cc.IDToken != "" {
		t.Fatalf("unexpected client credentials claims/tokens: %+v %+v", ccClaims, cc)
	}

	discovery, err := clientHTTP.Get(server.URL + "/.well-known/openid-configuration")
	if err != nil || discovery.StatusCode != http.StatusOK {
		t.Fatalf("discovery: %v status=%v", err, discovery.StatusCode)
	}
	discovery.Body.Close()
	jwks, err := clientHTTP.Get(server.URL + "/oauth2/jwks")
	if err != nil || jwks.StatusCode != http.StatusOK {
		t.Fatalf("jwks: %v status=%v", err, jwks.StatusCode)
	}
	var jwksBody struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := json.NewDecoder(jwks.Body).Decode(&jwksBody); err != nil {
		t.Fatalf("decode jwks: %v", err)
	}
	jwks.Body.Close()
	if len(jwksBody.Keys) != 1 || jwksBody.Keys[0]["kid"] != "test" {
		t.Fatalf("unexpected jwks: %+v", jwksBody)
	}
}

func postToken(t *testing.T, client *http.Client, baseURL string, form url.Values) service.TokenResponse {
	t.Helper()
	resp, err := client.PostForm(baseURL+"/oauth2/token", form)
	if err != nil {
		t.Fatalf("token request: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("token status = %d body=%s", resp.StatusCode, string(body))
	}
	var result service.TokenResponse
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		t.Fatalf("decode token response: %v", err)
	}
	return result
}

func tokenErrorIs(t *testing.T, resp *http.Response, want string) bool {
	t.Helper()
	var body struct {
		Error string `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return false
	}
	return strings.EqualFold(body.Error, want)
}

func writeTestSigningKey(t *testing.T) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	path := filepath.Join(t.TempDir(), "signing-key.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write signing key: %v", err)
	}
	return path
}

func testPublicKey(t *testing.T, path string) any {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read signing key: %v", err)
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		t.Fatal("invalid PEM")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatalf("parse signing key: %v", err)
	}
	return &key.(*rsa.PrivateKey).PublicKey
}
