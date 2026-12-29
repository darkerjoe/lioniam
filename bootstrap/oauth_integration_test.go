// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM bootstrap/oauth_integration_test
// +----------------------------------------------------------------------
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
	identityinfra "github.com/darkerjoe/lioniam/identity/infra"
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
	user, err := app.Authn.BootstrapPasswordUser(ctx, email, "OAuth Test", "valid password 123")
	if err != nil {
		t.Fatalf("BootstrapActiveUser: %v", err)
	}
	login, err := app.Authn.LoginPassword(ctx, identityservice.PasswordLoginInput{Identifier: email, Password: "valid password 123", IP: "127.0.0.1"})
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	redirectURI := "https://client.example.com/callback"
	client, _, err := app.Apps.Create(ctx, applicationservice.CreateInput{
		Name: "OAuth IT", Slug: "oauth-it-" + suffix, ClientType: applicationdomain.ClientPublic,
		TokenEndpointAuthMethod: applicationdomain.AuthMethodNone,
		AllowedGrantTypes:       []string{"authorization_code", "refresh_token"},
		RedirectURIs:            []string{redirectURI}, PostLogoutRedirectURIs: []string{"https://client.example.com/logout"},
		AllowedScopes: []string{"openid", "profile", "email", "offline_access", "iam.runtime"},
	})
	if err != nil {
		t.Fatalf("create public app: %v", err)
	}
	requirePKCE := false
	noPKCEPolicy, err := applicationdomain.ParseClaimPolicy([]byte(`{"id_token":["name"],"userinfo":["name"]}`))
	if err != nil {
		t.Fatalf("parse no-PKCE claim policy: %v", err)
	}
	noPKCEClient, noPKCESecret, err := app.Apps.Create(ctx, applicationservice.CreateInput{
		Name: "OAuth IT No PKCE", Slug: "oauth-it-nopkce-" + suffix, ClientType: applicationdomain.ClientConfidential,
		TokenEndpointAuthMethod: applicationdomain.AuthMethodBasic, RequirePKCE: &requirePKCE,
		AllowedGrantTypes: []string{"authorization_code"}, RedirectURIs: []string{redirectURI},
		AllowedScopes: []string{"openid", "profile", "email"},
		ClaimPolicy:   &noPKCEPolicy,
	})
	if err != nil {
		t.Fatalf("create no-PKCE app: %v", err)
	}
	server := httptest.NewServer(app.Handler)
	defer server.Close()
	clientHTTP := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	verifier := "oauth-it-pkce-verifier-0123456789abcdefghijklmnopqrstuvwxyz"
	challenge := crypto.PKCEChallengeS256(verifier)
	authParams := url.Values{
		"response_type": {"code"}, "client_id": {client.AppID()}, "redirect_uri": {redirectURI},
		"scope": {"openid profile email offline_access iam.runtime"}, "state": {"state-it"}, "nonce": {"nonce-it"},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"},
	}

	badRedirect := cloneValues(authParams)
	badRedirect.Set("redirect_uri", "https://evil.example.com/callback")
	badRedirectResponse, err := clientHTTP.Get(server.URL + "/oauth2/authorize?" + badRedirect.Encode())
	if err != nil {
		t.Fatalf("invalid redirect request: %v", err)
	}
	if badRedirectResponse.StatusCode != http.StatusBadRequest || badRedirectResponse.Header.Get("Location") != "" {
		t.Fatalf("invalid redirect should return 400 without redirect, got %d location=%q", badRedirectResponse.StatusCode, badRedirectResponse.Header.Get("Location"))
	}
	if code := oauthJSONError(t, badRedirectResponse); code != "invalid_request" {
		t.Fatalf("invalid redirect error = %q, want invalid_request", code)
	}
	missingPKCE := cloneValues(authParams)
	missingPKCE.Del("code_challenge")
	missingPKCE.Del("code_challenge_method")
	missingPKCEResponse, err := clientHTTP.Get(server.URL + "/oauth2/authorize?" + missingPKCE.Encode())
	if err != nil {
		t.Fatalf("missing PKCE request: %v", err)
	}
	if code, state := redirectError(t, missingPKCEResponse); code != "invalid_request" || state != "state-it" {
		t.Fatalf("missing PKCE redirect error = %q state=%q", code, state)
	}
	badResponseType := cloneValues(authParams)
	badResponseType.Set("response_type", "token")
	badResponseTypeResponse, err := clientHTTP.Get(server.URL + "/oauth2/authorize?" + badResponseType.Encode())
	if err != nil {
		t.Fatalf("bad response_type request: %v", err)
	}
	if code, _ := redirectError(t, badResponseTypeResponse); code != "unsupported_response_type" {
		t.Fatalf("bad response_type error = %q", code)
	}
	badScope := cloneValues(authParams)
	badScope.Set("scope", "openid forbidden")
	badScopeResponse, err := clientHTTP.Get(server.URL + "/oauth2/authorize?" + badScope.Encode())
	if err != nil {
		t.Fatalf("bad scope request: %v", err)
	}
	if code, _ := redirectError(t, badScopeResponse); code != "invalid_scope" {
		t.Fatalf("bad scope error = %q", code)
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
		"client_id": {client.AppID()}, "code_verifier": {verifier},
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
	if idClaims["sub"] != user.ID() || idClaims["aud"] != client.AppID() || idClaims["nonce"] != "nonce-it" || idClaims["acr"] != "urn:lioniam:acr:password" {
		t.Fatalf("unexpected ID token claims: %+v", idClaims)
	}
	if _, ok := idClaims["email"]; ok {
		t.Fatalf("ID token must not contain email by default: %+v", idClaims)
	}
	if _, ok := idClaims["email_verified"]; ok {
		t.Fatalf("ID token must not contain email_verified by default: %+v", idClaims)
	}
	introspectAccess, err := clientHTTP.PostForm(server.URL+"/oauth2/introspect", url.Values{
		"token": {tokens.AccessToken}, "token_type_hint": {"access_token"}, "client_id": {client.AppID()},
	})
	if err != nil || introspectAccess.StatusCode != http.StatusOK {
		t.Fatalf("introspect access token: %v status=%v", err, introspectAccess.StatusCode)
	}
	var accessInfo struct {
		Active   bool   `json:"active"`
		Sub      string `json:"sub"`
		ClientID string `json:"client_id"`
		Scope    string `json:"scope"`
	}
	if err := json.NewDecoder(introspectAccess.Body).Decode(&accessInfo); err != nil {
		t.Fatalf("decode introspection: %v", err)
	}
	introspectAccess.Body.Close()
	if !accessInfo.Active || accessInfo.Sub != user.ID() || accessInfo.ClientID != client.AppID() || !strings.Contains(accessInfo.Scope, "openid") {
		t.Fatalf("unexpected introspection: %+v", accessInfo)
	}
	inactiveIntrospection, err := clientHTTP.PostForm(server.URL+"/oauth2/introspect", url.Values{
		"token": {"not-a-token"}, "client_id": {client.AppID()},
	})
	if err != nil || inactiveIntrospection.StatusCode != http.StatusOK {
		t.Fatalf("introspect invalid token: %v status=%v", err, inactiveIntrospection.StatusCode)
	}
	var inactiveInfo struct {
		Active bool `json:"active"`
	}
	if err := json.NewDecoder(inactiveIntrospection.Body).Decode(&inactiveInfo); err != nil {
		t.Fatalf("decode invalid introspection: %v", err)
	}
	inactiveIntrospection.Body.Close()
	if inactiveInfo.Active {
		t.Fatal("invalid token should be inactive")
	}
	userInfoRequest, err := http.NewRequest(http.MethodGet, server.URL+"/oauth2/userinfo", nil)
	if err != nil {
		t.Fatalf("build userinfo request: %v", err)
	}
	userInfoRequest.Header.Set("Authorization", "Bearer "+tokens.AccessToken)
	userInfoResponse, err := clientHTTP.Do(userInfoRequest)
	if err != nil || userInfoResponse.StatusCode != http.StatusOK {
		t.Fatalf("userinfo: %v status=%v", err, userInfoResponse.StatusCode)
	}
	var userInfo map[string]any
	if err := json.NewDecoder(userInfoResponse.Body).Decode(&userInfo); err != nil {
		t.Fatalf("decode userinfo: %v", err)
	}
	userInfoResponse.Body.Close()
	if userInfo["sub"] != user.ID() || userInfo["email"] != email || userInfo["name"] != "OAuth Test" {
		t.Fatalf("unexpected userinfo: %+v", userInfo)
	}
	missingUserInfo, err := clientHTTP.Get(server.URL + "/oauth2/userinfo")
	if err != nil || missingUserInfo.StatusCode != http.StatusUnauthorized {
		t.Fatalf("userinfo without token: %v status=%v", err, missingUserInfo.StatusCode)
	}
	if got := missingUserInfo.Header.Get("WWW-Authenticate"); got != `Bearer realm="lioniam"` {
		t.Fatalf("userinfo missing-token challenge = %q, want Bearer realm", got)
	}
	missingUserInfo.Body.Close()

	postUserInfoRequest, err := http.NewRequest(http.MethodPost, server.URL+"/oauth2/userinfo", strings.NewReader(url.Values{
		"access_token": {tokens.AccessToken},
	}.Encode()))
	if err != nil {
		t.Fatalf("build userinfo POST body request: %v", err)
	}
	postUserInfoRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postUserInfoResponse, err := clientHTTP.Do(postUserInfoRequest)
	if err != nil || postUserInfoResponse.StatusCode != http.StatusOK {
		t.Fatalf("userinfo POST body: %v status=%v", err, postUserInfoResponse.StatusCode)
	}
	var postUserInfo map[string]any
	if err := json.NewDecoder(postUserInfoResponse.Body).Decode(&postUserInfo); err != nil {
		t.Fatalf("decode userinfo POST body: %v", err)
	}
	postUserInfoResponse.Body.Close()
	if postUserInfo["sub"] != user.ID() {
		t.Fatalf("unexpected userinfo POST body: %+v", postUserInfo)
	}

	userStore := identityinfra.NewUserStore(app.DB)
	currentUser, err := userStore.FindByID(ctx, user.ID())
	if err != nil {
		t.Fatalf("find user for verification test: %v", err)
	}
	verifiedAt := currentUser.EmailVerifiedAt()
	if _, err := app.DB.Exec(ctx, `UPDATE users SET email_verified_at = NULL, updated_at = $2 WHERE id = $1::uuid`, currentUser.ID(), time.Now().UTC()); err != nil {
		t.Fatalf("unverify user email: %v", err)
	}
	unverifiedUserInfoRequest, err := http.NewRequest(http.MethodGet, server.URL+"/oauth2/userinfo", nil)
	if err != nil {
		t.Fatalf("build unverified userinfo request: %v", err)
	}
	unverifiedUserInfoRequest.Header.Set("Authorization", "Bearer "+tokens.AccessToken)
	unverifiedUserInfoResponse, err := clientHTTP.Do(unverifiedUserInfoRequest)
	if err != nil || unverifiedUserInfoResponse.StatusCode != http.StatusOK {
		t.Fatalf("unverified userinfo: %v status=%v", err, unverifiedUserInfoResponse.StatusCode)
	}
	var unverifiedUserInfo map[string]any
	if err := json.NewDecoder(unverifiedUserInfoResponse.Body).Decode(&unverifiedUserInfo); err != nil {
		t.Fatalf("decode unverified userinfo: %v", err)
	}
	unverifiedUserInfoResponse.Body.Close()
	if _, ok := unverifiedUserInfo["email"]; ok {
		t.Fatalf("unverified userinfo must omit email: %+v", unverifiedUserInfo)
	}
	if _, ok := unverifiedUserInfo["email_verified"]; ok {
		t.Fatalf("unverified userinfo must omit email_verified: %+v", unverifiedUserInfo)
	}
	if _, err := app.DB.Exec(ctx, `UPDATE users SET email_verified_at = $2, updated_at = $3 WHERE id = $1::uuid`, currentUser.ID(), verifiedAt, time.Now().UTC()); err != nil {
		t.Fatalf("restore user email verification: %v", err)
	}

	refreshForm := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tokens.RefreshToken}, "client_id": {client.AppID()}}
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
	revokedRefresh, err := clientHTTP.PostForm(server.URL+"/oauth2/introspect", url.Values{
		"token": {refreshed.RefreshToken}, "token_type_hint": {"refresh_token"}, "client_id": {client.AppID()},
	})
	if err != nil || revokedRefresh.StatusCode != http.StatusOK {
		t.Fatalf("introspect revoked refresh: %v status=%v", err, revokedRefresh.StatusCode)
	}
	var revokedInfo struct {
		Active bool `json:"active"`
	}
	if err := json.NewDecoder(revokedRefresh.Body).Decode(&revokedInfo); err != nil {
		t.Fatalf("decode revoked introspection: %v", err)
	}
	revokedRefresh.Body.Close()
	if revokedInfo.Active {
		t.Fatal("revoked refresh family should be inactive")
	}

	secondRequest, err := http.NewRequest(http.MethodGet, server.URL+"/oauth2/authorize?"+authParams.Encode(), nil)
	if err != nil {
		t.Fatalf("build second authorize request: %v", err)
	}
	secondRequest.AddCookie(&http.Cookie{Name: "lioniam_session", Value: login.SessionToken})
	secondResponse, err := clientHTTP.Do(secondRequest)
	if err != nil || secondResponse.StatusCode != http.StatusFound {
		t.Fatalf("second authorize: %v status=%v", err, secondResponse.StatusCode)
	}
	secondCallback, err := url.Parse(secondResponse.Header.Get("Location"))
	if err != nil || secondCallback.Query().Get("code") == "" {
		t.Fatalf("second callback location = %q", secondResponse.Header.Get("Location"))
	}
	secondTokens := postToken(t, clientHTTP, server.URL, url.Values{
		"grant_type": {"authorization_code"}, "code": {secondCallback.Query().Get("code")}, "redirect_uri": {redirectURI},
		"client_id": {client.AppID()}, "code_verifier": {verifier},
	})
	revokeResponse, err := clientHTTP.PostForm(server.URL+"/oauth2/revoke", url.Values{
		"token": {secondTokens.RefreshToken}, "token_type_hint": {"refresh_token"}, "client_id": {client.AppID()},
	})
	if err != nil || revokeResponse.StatusCode != http.StatusOK {
		t.Fatalf("revoke refresh: %v status=%v", err, revokeResponse.StatusCode)
	}
	revokeResponse.Body.Close()
	secondRefresh, err := clientHTTP.PostForm(server.URL+"/oauth2/token", url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {secondTokens.RefreshToken}, "client_id": {client.AppID()},
	})
	if err != nil {
		t.Fatalf("refresh after revoke: %v", err)
	}
	defer secondRefresh.Body.Close()
	if secondRefresh.StatusCode != http.StatusBadRequest || !tokenErrorIs(t, secondRefresh, "invalid_grant") {
		t.Fatalf("refresh after revoke should return invalid_grant")
	}

	reuseCode, _ := authorizeCode(t, server.URL, clientHTTP, authParams, login.SessionToken)
	if reuseCode == "" {
		t.Fatal("code reuse setup should issue an authorization code")
	}
	reuseTokens := postToken(t, clientHTTP, server.URL, url.Values{
		"grant_type": {"authorization_code"}, "code": {reuseCode}, "redirect_uri": {redirectURI},
		"client_id": {client.AppID()}, "code_verifier": {verifier},
	})
	if reuseTokens.AccessToken == "" || reuseTokens.RefreshToken == "" {
		t.Fatalf("code reuse setup tokens invalid: %+v", reuseTokens)
	}
	reuseTokenResponse, err := clientHTTP.PostForm(server.URL+"/oauth2/token", url.Values{
		"grant_type": {"authorization_code"}, "code": {reuseCode}, "redirect_uri": {redirectURI},
		"client_id": {client.AppID()}, "code_verifier": {verifier},
	})
	if err != nil {
		t.Fatalf("authorization code reuse request: %v", err)
	}
	defer reuseTokenResponse.Body.Close()
	if reuseTokenResponse.StatusCode != http.StatusBadRequest || !tokenErrorIs(t, reuseTokenResponse, "invalid_grant") {
		t.Fatalf("authorization code reuse should return invalid_grant, status=%d", reuseTokenResponse.StatusCode)
	}
	reuseIntrospection, err := clientHTTP.PostForm(server.URL+"/oauth2/introspect", url.Values{
		"token": {reuseTokens.AccessToken}, "token_type_hint": {"access_token"}, "client_id": {client.AppID()},
	})
	if err != nil || reuseIntrospection.StatusCode != http.StatusOK {
		t.Fatalf("introspect reused-code access token: %v status=%v", err, reuseIntrospection.StatusCode)
	}
	var reuseAccessInfo struct {
		Active bool `json:"active"`
	}
	if err := json.NewDecoder(reuseIntrospection.Body).Decode(&reuseAccessInfo); err != nil {
		t.Fatalf("decode reused-code introspection: %v", err)
	}
	reuseIntrospection.Body.Close()
	if reuseAccessInfo.Active {
		t.Fatal("access token should be revoked after authorization code reuse")
	}
	reuseUserInfoRequest, err := http.NewRequest(http.MethodGet, server.URL+"/oauth2/userinfo", nil)
	if err != nil {
		t.Fatalf("build reused-code userinfo request: %v", err)
	}
	reuseUserInfoRequest.Header.Set("Authorization", "Bearer "+reuseTokens.AccessToken)
	reuseUserInfoResponse, err := clientHTTP.Do(reuseUserInfoRequest)
	if err != nil || reuseUserInfoResponse.StatusCode != http.StatusUnauthorized {
		t.Fatalf("userinfo after code reuse: %v status=%v", err, reuseUserInfoResponse.StatusCode)
	}
	reuseUserInfoResponse.Body.Close()
	reuseRefreshResponse, err := clientHTTP.PostForm(server.URL+"/oauth2/token", url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {reuseTokens.RefreshToken}, "client_id": {client.AppID()},
	})
	if err != nil {
		t.Fatalf("refresh after code reuse: %v", err)
	}
	defer reuseRefreshResponse.Body.Close()
	if reuseRefreshResponse.StatusCode != http.StatusBadRequest || !tokenErrorIs(t, reuseRefreshResponse, "invalid_grant") {
		t.Fatalf("refresh after code reuse should return invalid_grant, status=%d", reuseRefreshResponse.StatusCode)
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
		"grant_type": {"client_credentials"}, "client_id": {confidential.AppID()},
		"client_secret": {secret}, "scope": {"iam.runtime"},
	})
	ccParsed, err := jwt.Parse(cc.AccessToken, func(token *jwt.Token) (any, error) {
		return testPublicKey(t, keyPath), nil
	}, jwt.WithValidMethods([]string{"RS256"}))
	if err != nil || !ccParsed.Valid {
		t.Fatalf("client credentials token validation: %v", err)
	}
	ccClaims := ccParsed.Claims.(jwt.MapClaims)
	if ccClaims["sub"] != confidential.AppID() || ccClaims["subject_type"] != "service" || cc.RefreshToken != "" || cc.IDToken != "" {
		t.Fatalf("unexpected client credentials claims/tokens: %+v %+v", ccClaims, cc)
	}
	badSecretResponse, err := clientHTTP.PostForm(server.URL+"/oauth2/token", url.Values{
		"grant_type": {"client_credentials"}, "client_id": {confidential.AppID()},
		"client_secret": {"wrong-secret"}, "scope": {"iam.runtime"},
	})
	if err != nil || badSecretResponse.StatusCode != http.StatusUnauthorized {
		t.Fatalf("bad client secret: %v status=%v", err, badSecretResponse.StatusCode)
	}
	badSecretResponse.Body.Close()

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

	// M5 一致性补充：不支持的客户端认证方式必须返回 Basic 挑战；
	// 不支持的授权类型、PKCE 方法与授权码重放必须按规范拒绝。
	basicClient, basicSecret, err := app.Apps.Create(ctx, applicationservice.CreateInput{
		Name: "OAuth Basic", Slug: "oauth-basic-" + suffix, ClientType: applicationdomain.ClientConfidential,
		TokenEndpointAuthMethod: applicationdomain.AuthMethodBasic, AllowedGrantTypes: []string{"client_credentials"},
		AllowedScopes: []string{"iam.runtime"},
	})
	if err != nil {
		t.Fatalf("create basic client: %v", err)
	}
	basicForm := url.Values{"grant_type": {"client_credentials"}, "scope": {"iam.runtime"}}
	basicReq, err := http.NewRequest(http.MethodPost, server.URL+"/oauth2/token", strings.NewReader(basicForm.Encode()))
	if err != nil {
		t.Fatalf("build basic token request: %v", err)
	}
	basicReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	basicReq.SetBasicAuth(basicClient.AppID(), basicSecret)
	basicResp, err := clientHTTP.Do(basicReq)
	if err != nil || basicResp.StatusCode != http.StatusOK {
		t.Fatalf("basic client credentials: %v status=%v", err, basicResp.StatusCode)
	}
	if got := basicResp.Header.Get("Cache-Control"); got != "no-store" {
		t.Fatalf("token response Cache-Control = %q, want no-store", got)
	}
	basicResp.Body.Close()

	badBasicReq, err := http.NewRequest(http.MethodPost, server.URL+"/oauth2/token", strings.NewReader(basicForm.Encode()))
	if err != nil {
		t.Fatalf("build bad basic token request: %v", err)
	}
	badBasicReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	badBasicReq.SetBasicAuth(basicClient.AppID(), "wrong-secret")
	badBasicResp, err := clientHTTP.Do(badBasicReq)
	if err != nil {
		t.Fatalf("bad basic token request: %v", err)
	}
	badBasicChallenge := badBasicResp.Header.Get("WWW-Authenticate")
	badBasicStatus := badBasicResp.StatusCode
	badBasicResp.Body.Close()
	if badBasicStatus != http.StatusUnauthorized || !strings.HasPrefix(badBasicChallenge, "Basic ") {
		t.Fatalf("bad basic auth status=%d challenge=%q", badBasicStatus, badBasicChallenge)
	}

	unsupportedGrant, err := clientHTTP.PostForm(server.URL+"/oauth2/token", url.Values{
		"grant_type": {"password"}, "client_id": {client.AppID()},
		"username": {email}, "password": {"valid password 123"},
	})
	if err != nil {
		t.Fatalf("unsupported grant request: %v", err)
	}
	if unsupportedGrant.StatusCode != http.StatusBadRequest || oauthJSONError(t, unsupportedGrant) != "unsupported_grant_type" {
		t.Fatalf("password grant should return unsupported_grant_type, status=%d", unsupportedGrant.StatusCode)
	}

	plainPKCE := cloneValues(authParams)
	plainPKCE.Set("code_challenge", verifier)
	plainPKCE.Set("code_challenge_method", "plain")
	plainPKCEResponse, err := clientHTTP.Get(server.URL + "/oauth2/authorize?" + plainPKCE.Encode())
	if err != nil {
		t.Fatalf("plain PKCE request: %v", err)
	}
	if code, _ := redirectError(t, plainPKCEResponse); code != "invalid_request" {
		t.Fatalf("plain PKCE error = %q, want invalid_request", code)
	}

	unsupportedResponseType := cloneValues(authParams)
	unsupportedResponseType.Set("response_type", "code token")
	unsupportedResponseTypeResponse, err := clientHTTP.Get(server.URL + "/oauth2/authorize?" + unsupportedResponseType.Encode())
	if err != nil {
		t.Fatalf("hybrid response_type request: %v", err)
	}
	if code, _ := redirectError(t, unsupportedResponseTypeResponse); code != "unsupported_response_type" {
		t.Fatalf("hybrid response_type error = %q, want unsupported_response_type", code)
	}

	promptNoneNoSession := cloneValues(authParams)
	promptNoneNoSession.Set("prompt", "none")
	promptNoneNoSessionResponse, err := clientHTTP.Get(server.URL + "/oauth2/authorize?" + promptNoneNoSession.Encode())
	if err != nil {
		t.Fatalf("prompt=none request: %v", err)
	}
	if code, state := redirectError(t, promptNoneNoSessionResponse); code != "login_required" || state != "state-it" {
		t.Fatalf("prompt=none without session = %q/%q, want login_required/state-it", code, state)
	}

	promptNoneWithSession := cloneValues(authParams)
	promptNoneWithSession.Set("prompt", "none")
	promptNoneWithSessionResponse := authorizeWithSession(t, clientHTTP, server.URL, promptNoneWithSession, login.SessionToken)
	promptNoneWithSessionCode, _ := redirectCode(t, promptNoneWithSessionResponse)
	if promptNoneWithSessionCode == "" {
		t.Fatal("prompt=none with session should issue an authorization code")
	}
	secondLoginTokens := postToken(t, clientHTTP, server.URL, url.Values{
		"grant_type": {"authorization_code"}, "code": {promptNoneWithSessionCode}, "redirect_uri": {redirectURI},
		"client_id": {client.AppID()}, "code_verifier": {verifier},
	})
	secondLoginID, err := jwt.Parse(secondLoginTokens.IDToken, func(token *jwt.Token) (any, error) {
		return testPublicKey(t, keyPath), nil
	}, jwt.WithValidMethods([]string{"RS256"}))
	if err != nil || !secondLoginID.Valid {
		t.Fatalf("second ID token validation: %v", err)
	}
	secondLoginClaims := secondLoginID.Claims.(jwt.MapClaims)
	if idClaims["auth_time"] != secondLoginClaims["auth_time"] {
		t.Fatalf("auth_time changed between logins: %v -> %v", idClaims["auth_time"], secondLoginClaims["auth_time"])
	}

	promptLogin := cloneValues(authParams)
	promptLogin.Set("prompt", "login")
	promptLoginResponse := authorizeWithSession(t, clientHTTP, server.URL, promptLogin, login.SessionToken)
	loginLocation, err = url.Parse(promptLoginResponse.Header.Get("Location"))
	if err != nil || promptLoginResponse.StatusCode != http.StatusFound || loginLocation.Path != "/auth/login" || loginLocation.Query().Get("request_id") == "" {
		t.Fatalf("prompt=login status=%d location=%q", promptLoginResponse.StatusCode, promptLoginResponse.Header.Get("Location"))
	}
	promptLoginResponse.Body.Close()
	resumeRequestID := loginLocation.Query().Get("request_id")
	resumeResponse := authorizeWithSession(t, clientHTTP, server.URL, url.Values{"request_id": {resumeRequestID}}, login.SessionToken)
	if code, _ := redirectCode(t, resumeResponse); code == "" {
		t.Fatal("prompt=login resume should issue an authorization code")
	}

	maxAgeZero := cloneValues(authParams)
	maxAgeZero.Set("max_age", "0")
	maxAgeZeroResponse := authorizeWithSession(t, clientHTTP, server.URL, maxAgeZero, login.SessionToken)
	maxAgeLocation, err := url.Parse(maxAgeZeroResponse.Header.Get("Location"))
	if err != nil || maxAgeZeroResponse.StatusCode != http.StatusFound || maxAgeLocation.Path != "/auth/login" || maxAgeLocation.Query().Get("request_id") == "" {
		t.Fatalf("max_age=0 status=%d location=%q", maxAgeZeroResponse.StatusCode, maxAgeZeroResponse.Header.Get("Location"))
	}
	maxAgeZeroResponse.Body.Close()

	maxAgeLarge := cloneValues(authParams)
	maxAgeLarge.Set("max_age", "3600")
	maxAgeLargeResponse := authorizeWithSession(t, clientHTTP, server.URL, maxAgeLarge, login.SessionToken)
	if code, _ := redirectCode(t, maxAgeLargeResponse); code == "" {
		t.Fatal("max_age=3600 should issue an authorization code")
	}

	badMaxAge := cloneValues(authParams)
	badMaxAge.Set("max_age", "not-a-number")
	badMaxAgeResponse := authorizeWithSession(t, clientHTTP, server.URL, badMaxAge, login.SessionToken)
	if code, _ := redirectError(t, badMaxAgeResponse); code != "invalid_request" {
		t.Fatalf("bad max_age error = %q, want invalid_request", code)
	}

	promptConflict := cloneValues(authParams)
	promptConflict.Set("prompt", "none login")
	promptConflictResponse := authorizeWithSession(t, clientHTTP, server.URL, promptConflict, login.SessionToken)
	if code, _ := redirectError(t, promptConflictResponse); code != "invalid_request" {
		t.Fatalf("prompt=none+login error = %q, want invalid_request", code)
	}

	noPKCEParams := cloneValues(authParams)
	noPKCEParams.Set("client_id", noPKCEClient.AppID())
	noPKCEParams.Set("scope", "openid profile email")
	noPKCEParams.Del("code_challenge")
	noPKCEParams.Del("code_challenge_method")
	noPKCEResponse := authorizeWithSession(t, clientHTTP, server.URL, noPKCEParams, login.SessionToken)
	noPKCECode, _ := redirectCode(t, noPKCEResponse)
	if noPKCECode == "" {
		t.Fatal("client with require_pkce=false should authorize without PKCE")
	}
	noPKCEForm := url.Values{
		"grant_type": {"authorization_code"}, "code": {noPKCECode}, "redirect_uri": {redirectURI},
	}
	noPKCERequest, err := http.NewRequest(http.MethodPost, server.URL+"/oauth2/token", strings.NewReader(noPKCEForm.Encode()))
	if err != nil {
		t.Fatalf("build no-PKCE token request: %v", err)
	}
	noPKCERequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	noPKCERequest.SetBasicAuth(noPKCEClient.AppID(), noPKCESecret)
	noPKCETokenResponse, err := clientHTTP.Do(noPKCERequest)
	if err != nil {
		t.Fatalf("no-PKCE token request: %v", err)
	}
	defer noPKCETokenResponse.Body.Close()
	if noPKCETokenResponse.StatusCode != http.StatusOK {
		t.Fatalf("no-PKCE token status = %d", noPKCETokenResponse.StatusCode)
	}
	var noPKCEToken service.TokenResponse
	if err := json.NewDecoder(noPKCETokenResponse.Body).Decode(&noPKCEToken); err != nil || noPKCEToken.AccessToken == "" {
		t.Fatalf("no-PKCE token response invalid: %v %+v", err, noPKCEToken)
	}
	noPKCEID, err := jwt.Parse(noPKCEToken.IDToken, func(token *jwt.Token) (any, error) {
		return testPublicKey(t, keyPath), nil
	}, jwt.WithValidMethods([]string{"RS256"}))
	if err != nil || !noPKCEID.Valid {
		t.Fatalf("no-PKCE ID token validation: %v", err)
	}
	noPKCEClaims := noPKCEID.Claims.(jwt.MapClaims)
	if noPKCEClaims["name"] != "OAuth Test" {
		t.Fatalf("no-PKCE ID token missing policy name: %+v", noPKCEClaims)
	}
	if _, ok := noPKCEClaims["email"]; ok {
		t.Fatalf("no-PKCE client policy must not release email in ID token: %+v", noPKCEClaims)
	}
	noPKCEUserInfoRequest, err := http.NewRequest(http.MethodGet, server.URL+"/oauth2/userinfo", nil)
	if err != nil {
		t.Fatalf("build no-PKCE userinfo request: %v", err)
	}
	noPKCEUserInfoRequest.Header.Set("Authorization", "Bearer "+noPKCEToken.AccessToken)
	noPKCEUserInfoResponse, err := clientHTTP.Do(noPKCEUserInfoRequest)
	if err != nil || noPKCEUserInfoResponse.StatusCode != http.StatusOK {
		t.Fatalf("no-PKCE userinfo: %v status=%v", err, noPKCEUserInfoResponse.StatusCode)
	}
	var noPKCEUserInfo map[string]any
	if err := json.NewDecoder(noPKCEUserInfoResponse.Body).Decode(&noPKCEUserInfo); err != nil {
		t.Fatalf("decode no-PKCE userinfo: %v", err)
	}
	noPKCEUserInfoResponse.Body.Close()
	if noPKCEUserInfo["sub"] != user.ID() || noPKCEUserInfo["name"] != "OAuth Test" {
		t.Fatalf("unexpected no-PKCE userinfo: %+v", noPKCEUserInfo)
	}
	if _, ok := noPKCEUserInfo["email"]; ok {
		t.Fatalf("no-PKCE client policy must not release email in UserInfo: %+v", noPKCEUserInfo)
	}

	claimsAuthParams := cloneValues(authParams)
	claimsAuthParams.Set("scope", "openid")
	claimsAuthParams.Set("claims", `{"userinfo":{"name":{"essential":true}},"id_token":{"name":{"essential":true}}}`)
	claimsCode, _ := authorizeCode(t, server.URL, clientHTTP, claimsAuthParams, login.SessionToken)
	claimsTokens := postToken(t, clientHTTP, server.URL, url.Values{
		"grant_type": {"authorization_code"}, "code": {claimsCode}, "redirect_uri": {redirectURI},
		"client_id": {client.AppID()}, "code_verifier": {verifier},
	})
	if claimsTokens.IDToken == "" {
		t.Fatal("claims request flow should issue an ID token")
	}
	claimsID, err := jwt.Parse(claimsTokens.IDToken, func(token *jwt.Token) (any, error) {
		return testPublicKey(t, keyPath), nil
	}, jwt.WithValidMethods([]string{"RS256"}))
	if err != nil || !claimsID.Valid {
		t.Fatalf("claims request ID token validation: %v", err)
	}
	claimsIDClaims := claimsID.Claims.(jwt.MapClaims)
	if claimsIDClaims["name"] != "OAuth Test" {
		t.Fatalf("essential id_token name claim missing: %+v", claimsIDClaims)
	}
	claimsUserInfoRequest, err := http.NewRequest(http.MethodGet, server.URL+"/oauth2/userinfo", nil)
	if err != nil {
		t.Fatalf("build claims userinfo request: %v", err)
	}
	claimsUserInfoRequest.Header.Set("Authorization", "Bearer "+claimsTokens.AccessToken)
	claimsUserInfoResponse, err := clientHTTP.Do(claimsUserInfoRequest)
	if err != nil || claimsUserInfoResponse.StatusCode != http.StatusOK {
		t.Fatalf("claims userinfo: %v status=%v", err, claimsUserInfoResponse.StatusCode)
	}
	var claimsUserInfo map[string]any
	if err := json.NewDecoder(claimsUserInfoResponse.Body).Decode(&claimsUserInfo); err != nil {
		t.Fatalf("decode claims userinfo: %v", err)
	}
	claimsUserInfoResponse.Body.Close()
	if claimsUserInfo["name"] != "OAuth Test" {
		t.Fatalf("essential userinfo name claim missing: %+v", claimsUserInfo)
	}
	unsupportedClaimsParams := cloneValues(authParams)
	unsupportedClaimsParams.Set("scope", "openid")
	unsupportedClaimsParams.Set("claims", `{"id_token":{"email":{"essential":true}}}`)
	unsupportedClaimsResponse := authorizeWithSession(t, clientHTTP, server.URL, unsupportedClaimsParams, login.SessionToken)
	if code, _ := redirectError(t, unsupportedClaimsResponse); code != "invalid_request" {
		t.Fatalf("unauthorized essential claims error = %q, want invalid_request", code)
	}

	requestObjectParams := cloneValues(authParams)
	requestObjectParams.Set("request", "eyJhbGciOiJub25lIn0.eyJpc3MiOiJ0ZXN0In0.")
	requestObjectResponse := authorizeWithSession(t, clientHTTP, server.URL, requestObjectParams, login.SessionToken)
	if code, _ := redirectError(t, requestObjectResponse); code != "request_not_supported" {
		t.Fatalf("request object error = %q, want request_not_supported", code)
	}
	requestURIParams := cloneValues(authParams)
	requestURIParams.Set("request_uri", "https://client.example/request.jwt")
	requestURIResponse := authorizeWithSession(t, clientHTTP, server.URL, requestURIParams, login.SessionToken)
	if code, _ := redirectError(t, requestURIResponse); code != "request_uri_not_supported" {
		t.Fatalf("request_uri error = %q, want request_uri_not_supported", code)
	}

	badVerifierCode, _ := authorizeCode(t, server.URL, clientHTTP, authParams, login.SessionToken)
	badVerifierForm := url.Values{
		"grant_type": {"authorization_code"}, "code": {badVerifierCode}, "redirect_uri": {redirectURI},
		"client_id": {client.AppID()}, "code_verifier": {verifier + "-wrong"},
	}
	badVerifierResponse, err := clientHTTP.PostForm(server.URL+"/oauth2/token", badVerifierForm)
	if err != nil {
		t.Fatalf("wrong verifier request: %v", err)
	}
	if badVerifierResponse.StatusCode != http.StatusBadRequest || !tokenErrorIs(t, badVerifierResponse, "invalid_grant") {
		t.Fatalf("wrong verifier should return invalid_grant, status=%d", badVerifierResponse.StatusCode)
	}
	replayedAfterFailure, err := clientHTTP.PostForm(server.URL+"/oauth2/token", url.Values{
		"grant_type": {"authorization_code"}, "code": {badVerifierCode}, "redirect_uri": {redirectURI},
		"client_id": {client.AppID()}, "code_verifier": {verifier},
	})
	if err != nil {
		t.Fatalf("replay after PKCE failure: %v", err)
	}
	if replayedAfterFailure.StatusCode != http.StatusBadRequest || !tokenErrorIs(t, replayedAfterFailure, "invalid_grant") {
		t.Fatalf("code must be consumed after failed PKCE, status=%d", replayedAfterFailure.StatusCode)
	}

	badRedirectCode, _ := authorizeCode(t, server.URL, clientHTTP, authParams, login.SessionToken)
	badRedirectForm := url.Values{
		"grant_type": {"authorization_code"}, "code": {badRedirectCode}, "redirect_uri": {"https://evil.example.com/callback"},
		"client_id": {client.AppID()}, "code_verifier": {verifier},
	}
	badRedirectToken, err := clientHTTP.PostForm(server.URL+"/oauth2/token", badRedirectForm)
	if err != nil {
		t.Fatalf("token redirect mismatch request: %v", err)
	}
	if badRedirectToken.StatusCode != http.StatusBadRequest || !tokenErrorIs(t, badRedirectToken, "invalid_grant") {
		t.Fatalf("token redirect mismatch should return invalid_grant, status=%d", badRedirectToken.StatusCode)
	}

	profileDisplayName := "OAuth Profile"
	profileLocale := "en-US"
	profileTimezone := "UTC"
	if _, err := app.Auth.UpdateUserProfile(ctx, user.ID(), login.User.ID(), identityservice.UpdateUserProfileInput{
		DisplayName: &profileDisplayName, Locale: &profileLocale, Timezone: &profileTimezone,
		ProfileClaims: []byte(`{"given_name":"OAuth","family_name":"Profile","middle_name":"M","nickname":"oauth","preferred_username":"oauth-profile","profile":"https://example.com/profile","picture":"https://example.com/picture.png","website":"https://example.com","gender":"other","birthdate":"2000-01-01"}`),
	}); err != nil {
		t.Fatalf("update profile for OIDC claims: %v", err)
	}
	profileParams := cloneValues(authParams)
	profileParams.Set("scope", "openid profile")
	profileCode, _ := authorizeCode(t, server.URL, clientHTTP, profileParams, login.SessionToken)
	profileTokens := postToken(t, clientHTTP, server.URL, url.Values{
		"grant_type": {"authorization_code"}, "code": {profileCode}, "redirect_uri": {redirectURI},
		"client_id": {client.AppID()}, "code_verifier": {verifier},
	})
	profileUserInfoRequest, err := http.NewRequest(http.MethodGet, server.URL+"/oauth2/userinfo", nil)
	if err != nil {
		t.Fatalf("build profile userinfo request: %v", err)
	}
	profileUserInfoRequest.Header.Set("Authorization", "Bearer "+profileTokens.AccessToken)
	profileUserInfoResponse, err := clientHTTP.Do(profileUserInfoRequest)
	if err != nil || profileUserInfoResponse.StatusCode != http.StatusOK {
		t.Fatalf("profile userinfo: %v status=%v", err, profileUserInfoResponse.StatusCode)
	}
	var profileUserInfo map[string]any
	if err := json.NewDecoder(profileUserInfoResponse.Body).Decode(&profileUserInfo); err != nil {
		t.Fatalf("decode profile userinfo: %v", err)
	}
	profileUserInfoResponse.Body.Close()
	expectedProfileClaims := map[string]any{
		"name": "OAuth Profile", "given_name": "OAuth", "family_name": "Profile", "middle_name": "M",
		"nickname": "oauth", "preferred_username": "oauth-profile", "profile": "https://example.com/profile",
		"picture": "https://example.com/picture.png", "website": "https://example.com", "gender": "other",
		"birthdate": "2000-01-01", "zoneinfo": "UTC", "locale": "en-US",
	}
	for claim, expected := range expectedProfileClaims {
		if profileUserInfo[claim] != expected {
			t.Fatalf("profile userinfo claim %s = %v, want %v", claim, profileUserInfo[claim], expected)
		}
	}
	if updatedAt, ok := profileUserInfo["updated_at"].(float64); !ok || updatedAt <= 0 {
		t.Fatalf("profile userinfo missing numeric updated_at: %+v", profileUserInfo)
	}

	logoutURL := server.URL + "/oauth2/logout?" + url.Values{
		"client_id": {client.AppID()}, "post_logout_redirect_uri": {"https://client.example.com/logout"}, "state": {"logout-it"},
	}.Encode()
	logoutRequest, err := http.NewRequest(http.MethodGet, logoutURL, nil)
	if err != nil {
		t.Fatalf("build logout request: %v", err)
	}
	logoutRequest.AddCookie(&http.Cookie{Name: "lioniam_session", Value: login.SessionToken})
	logoutResponse, err := clientHTTP.Do(logoutRequest)
	if err != nil || logoutResponse.StatusCode != http.StatusFound {
		t.Fatalf("logout: %v status=%v", err, logoutResponse.StatusCode)
	}
	logoutLocation, err := url.Parse(logoutResponse.Header.Get("Location"))
	if err != nil || logoutLocation.Scheme+"://"+logoutLocation.Host+logoutLocation.Path != "https://client.example.com/logout" || logoutLocation.Query().Get("state") != "logout-it" {
		t.Fatalf("unexpected logout redirect: %q", logoutResponse.Header.Get("Location"))
	}
	sessionRequest, err := http.NewRequest(http.MethodGet, server.URL+"/v1/auth/session", nil)
	if err != nil {
		t.Fatalf("build session request: %v", err)
	}
	sessionRequest.AddCookie(&http.Cookie{Name: "lioniam_session", Value: login.SessionToken})
	sessionResponse, err := clientHTTP.Do(sessionRequest)
	if err != nil || sessionResponse.StatusCode != http.StatusOK {
		t.Fatalf("session after logout: %v status=%v", err, sessionResponse.StatusCode)
	}
	var sessionBody struct {
		Data struct {
			Authenticated bool `json:"authenticated"`
		} `json:"data"`
	}
	if err := json.NewDecoder(sessionResponse.Body).Decode(&sessionBody); err != nil {
		t.Fatalf("decode session after logout: %v", err)
	}
	sessionResponse.Body.Close()
	if sessionBody.Data.Authenticated {
		t.Fatal("session should be invalid after logout")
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

func authorizeCode(t *testing.T, serverURL string, client *http.Client, authParams url.Values, sessionToken string) (string, string) {
	t.Helper()
	first, err := client.Get(serverURL + "/oauth2/authorize?" + authParams.Encode())
	if err != nil {
		t.Fatalf("initial authorize: %v", err)
	}
	first.Body.Close()
	if first.StatusCode != http.StatusFound {
		t.Fatalf("initial authorize status = %d, want 302", first.StatusCode)
	}
	loginLocation, err := url.Parse(first.Header.Get("Location"))
	if err != nil || loginLocation.Path != "/auth/login" || loginLocation.Query().Get("request_id") == "" {
		t.Fatalf("initial authorize location = %q", first.Header.Get("Location"))
	}
	requestID := loginLocation.Query().Get("request_id")
	req, err := http.NewRequest(http.MethodGet, serverURL+"/oauth2/authorize?request_id="+url.QueryEscape(requestID), nil)
	if err != nil {
		t.Fatalf("build resume request: %v", err)
	}
	req.AddCookie(&http.Cookie{Name: "lioniam_session", Value: sessionToken})
	resumed, err := client.Do(req)
	if err != nil {
		t.Fatalf("resume authorize: %v", err)
	}
	resumed.Body.Close()
	if resumed.StatusCode != http.StatusFound {
		t.Fatalf("resume authorize status = %d, want 302", resumed.StatusCode)
	}
	callback, err := url.Parse(resumed.Header.Get("Location"))
	if err != nil {
		t.Fatalf("parse callback location: %v", err)
	}
	code := callback.Query().Get("code")
	if code == "" {
		t.Fatalf("callback has no code: %q", resumed.Header.Get("Location"))
	}
	return code, callback.Query().Get("state")
}

func cloneValues(values url.Values) url.Values {
	clone := make(url.Values, len(values))
	for key, items := range values {
		clone[key] = append([]string(nil), items...)
	}
	return clone
}

func oauthJSONError(t *testing.T, resp *http.Response) string {
	t.Helper()
	defer resp.Body.Close()
	var body struct {
		Error string `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode OAuth error: %v", err)
	}
	return body.Error
}

func authorizeWithSession(t *testing.T, client *http.Client, serverURL string, params url.Values, sessionToken string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, serverURL+"/oauth2/authorize?"+params.Encode(), nil)
	if err != nil {
		t.Fatalf("build authorize request: %v", err)
	}
	req.AddCookie(&http.Cookie{Name: "lioniam_session", Value: sessionToken})
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("authorize request: %v", err)
	}
	return resp
}

func redirectCode(t *testing.T, resp *http.Response) (string, string) {
	t.Helper()
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("redirect status = %d, want 302", resp.StatusCode)
	}
	location, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatalf("parse redirect location: %v", err)
	}
	return location.Query().Get("code"), location.Query().Get("state")
}

func redirectError(t *testing.T, resp *http.Response) (string, string) {
	t.Helper()
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("redirect status = %d, want 302", resp.StatusCode)
	}
	location, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatalf("parse redirect location: %v", err)
	}
	return location.Query().Get("error"), location.Query().Get("state")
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
