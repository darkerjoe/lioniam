// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: OAuth service use case tests with in-memory fakes
// +----------------------------------------------------------------------
package service

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	applicationdomain "github.com/darkerjoe/lioniam/application/domain"
	identitydomain "github.com/darkerjoe/lioniam/identity/domain"
	identityservice "github.com/darkerjoe/lioniam/identity/service"
	"github.com/darkerjoe/lioniam/oauth/domain"
	"github.com/darkerjoe/lioniam/platform/clock"
	platformcrypto "github.com/darkerjoe/lioniam/platform/crypto"
	"github.com/golang-jwt/jwt/v5"
)

const (
	oauthSvcAppID      = "019b0000-0000-7000-8000-000000000301"
	oauthSvcOtherAppID = "019b0000-0000-7000-8000-000000000302"
	oauthSvcUserID     = "019b0000-0000-7000-8000-000000000303"
	oauthSvcSessionID  = "019b0000-0000-7000-8000-000000000304"
	oauthSvcRedirect   = "https://client.example.com/callback"
	oauthSvcPostLogout = "https://client.example.com/logout"
	oauthSvcIssuer     = "https://issuer.example.com"
	oauthSvcAudience   = "lioniam"
	oauthSvcAuthUI     = "https://auth.example.com"
	oauthSvcSessionRaw = "session-token"
)

var oauthSvcNow = time.Now().UTC().Truncate(time.Second)

var (
	oauthSvcKeyOnce sync.Once
	oauthSvcKey     platformcrypto.SigningKey
)

func oauthSvcTestSigningKey(t *testing.T) platformcrypto.SigningKey {
	t.Helper()
	oauthSvcKeyOnce.Do(func() {
		privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			panic(err)
		}
		oauthSvcKey = platformcrypto.SigningKey{
			KID: "test-kid", Algorithm: "ES256", Signer: privateKey, Public: &privateKey.PublicKey,
		}
	})
	return oauthSvcKey
}

type fakeOAuthSvcKeys struct {
	key     platformcrypto.SigningKey
	current error
	find    error
}

func (k *fakeOAuthSvcKeys) Current(context.Context) (platformcrypto.SigningKey, error) {
	if k.current != nil {
		return platformcrypto.SigningKey{}, k.current
	}
	return k.key, nil
}

func (k *fakeOAuthSvcKeys) Keys(context.Context) ([]platformcrypto.SigningKey, error) {
	if k.current != nil {
		return nil, k.current
	}
	return []platformcrypto.SigningKey{k.key}, nil
}

func (k *fakeOAuthSvcKeys) Find(_ context.Context, kid string) (platformcrypto.SigningKey, error) {
	if k.find != nil {
		return platformcrypto.SigningKey{}, k.find
	}
	if kid != k.key.KID {
		return platformcrypto.SigningKey{}, errors.New("unknown key id")
	}
	return k.key, nil
}

type fakeOAuthSvcApps struct {
	apps    map[string]applicationdomain.Application
	authApp applicationdomain.Application
	authErr error
	findErr error
}

func (a *fakeOAuthSvcApps) FindByID(_ context.Context, appID string) (applicationdomain.Application, error) {
	if a.findErr != nil {
		return applicationdomain.Application{}, a.findErr
	}
	app, ok := a.apps[appID]
	if !ok {
		return applicationdomain.Application{}, applicationdomain.ErrNotFound
	}
	return app, nil
}

func (a *fakeOAuthSvcApps) AuthenticateClient(context.Context, string, string, string) (applicationdomain.Application, error) {
	if a.authErr != nil {
		return applicationdomain.Application{}, a.authErr
	}
	if a.authApp.AppID() != "" {
		return a.authApp, nil
	}
	return applicationdomain.Application{}, applicationdomain.ErrInvalidClient
}

type fakeOAuthSvcUsers struct {
	users map[string]identitydomain.User
}

func (u *fakeOAuthSvcUsers) FindByID(_ context.Context, id string) (identitydomain.User, error) {
	user, ok := u.users[id]
	if !ok {
		return identitydomain.User{}, identitydomain.ErrNotFound
	}
	return user, nil
}

type fakeOAuthSvcSessions struct {
	session     identityservice.SessionUser
	currentErr  error
	logoutErr   error
	logoutCalls int
}

func (s *fakeOAuthSvcSessions) CurrentSession(context.Context, string) (identityservice.SessionUser, error) {
	if s.currentErr != nil {
		return identityservice.SessionUser{}, s.currentErr
	}
	return s.session, nil
}

func (s *fakeOAuthSvcSessions) Logout(context.Context, string) error {
	s.logoutCalls++
	return s.logoutErr
}

type fakeOAuthSvcRequests struct {
	requests  map[string]domain.AuthorizeRequest
	createErr error
	findErr   error
	updateErr error
}

func (r *fakeOAuthSvcRequests) Create(_ context.Context, request domain.AuthorizeRequest) error {
	if r.createErr != nil {
		return r.createErr
	}
	r.requests[request.ID] = request
	return nil
}

func (r *fakeOAuthSvcRequests) FindByID(_ context.Context, id string) (domain.AuthorizeRequest, error) {
	if r.findErr != nil {
		return domain.AuthorizeRequest{}, r.findErr
	}
	request, ok := r.requests[id]
	if !ok {
		return domain.AuthorizeRequest{}, domain.ErrAuthorizeRequestNotFound
	}
	return request, nil
}

func (r *fakeOAuthSvcRequests) Update(_ context.Context, request domain.AuthorizeRequest) error {
	if r.updateErr != nil {
		return r.updateErr
	}
	r.requests[request.ID] = request
	return nil
}

type fakeOAuthSvcCodes struct {
	byHash        map[string]domain.AuthorizationCode
	createErr     error
	consumeErr    error
	consumeCode   domain.AuthorizationCode
	reused        bool
	reusedErr     error
	claims        map[string]string
	claimsErr     error
	lastCreatedID string
}

func (c *fakeOAuthSvcCodes) Create(_ context.Context, code domain.AuthorizationCode) error {
	if c.createErr != nil {
		return c.createErr
	}
	c.byHash[code.CodeHash] = code
	c.lastCreatedID = code.ID
	return nil
}

func (c *fakeOAuthSvcCodes) Consume(_ context.Context, codeHash string, _ time.Time) (domain.AuthorizationCode, error) {
	if c.consumeErr != nil {
		return c.consumeCode, c.consumeErr
	}
	code, ok := c.byHash[codeHash]
	if !ok {
		return domain.AuthorizationCode{}, domain.ErrCodeNotFound
	}
	return code, nil
}

func (c *fakeOAuthSvcCodes) IsReused(context.Context, string) (bool, error) {
	return c.reused, c.reusedErr
}

func (c *fakeOAuthSvcCodes) Claims(_ context.Context, codeID string) (string, error) {
	if c.claimsErr != nil {
		return "", c.claimsErr
	}
	return c.claims[codeID], nil
}

type fakeOAuthSvcRefresh struct {
	tokens          []domain.RefreshToken
	findErr         error
	createErr       error
	rotateErr       error
	revokedFamilies []string
	revokedSessions []string
	revokedCodes    []string
	rotateCalls     int
}

func (r *fakeOAuthSvcRefresh) Create(_ context.Context, token domain.RefreshToken) error {
	if r.createErr != nil {
		return r.createErr
	}
	r.tokens = append(r.tokens, token)
	return nil
}

func (r *fakeOAuthSvcRefresh) FindByHash(_ context.Context, tokenHash string) (domain.RefreshToken, error) {
	if r.findErr != nil {
		return domain.RefreshToken{}, r.findErr
	}
	for _, token := range r.tokens {
		if token.TokenHash == tokenHash {
			return token, nil
		}
	}
	return domain.RefreshToken{}, domain.ErrRefreshTokenNotFound
}

func (r *fakeOAuthSvcRefresh) Rotate(_ context.Context, oldID, newID string, now time.Time) error {
	r.rotateCalls++
	if r.rotateErr != nil {
		return r.rotateErr
	}
	for index := range r.tokens {
		if r.tokens[index].ID == oldID {
			r.tokens[index].RotatedAt = &now
			r.tokens[index].ReplacedByID = newID
			return nil
		}
	}
	return domain.ErrRefreshTokenNotFound
}

func (r *fakeOAuthSvcRefresh) RevokeFamily(_ context.Context, familyID, _ string, now time.Time) error {
	r.revokedFamilies = append(r.revokedFamilies, familyID)
	for index := range r.tokens {
		if r.tokens[index].FamilyID == familyID {
			r.tokens[index].RevokedAt = &now
		}
	}
	return nil
}

func (r *fakeOAuthSvcRefresh) RevokeBySessionID(_ context.Context, sessionID, _ string, now time.Time) error {
	r.revokedSessions = append(r.revokedSessions, sessionID)
	for index := range r.tokens {
		if r.tokens[index].SessionID == sessionID {
			r.tokens[index].RevokedAt = &now
		}
	}
	return nil
}

func (r *fakeOAuthSvcRefresh) RevokeByCodeID(_ context.Context, codeID, _ string, now time.Time) error {
	r.revokedCodes = append(r.revokedCodes, codeID)
	for index := range r.tokens {
		if r.tokens[index].CodeID == codeID {
			r.tokens[index].RevokedAt = &now
		}
	}
	return nil
}

type fakeOAuthSvcTx struct {
	calls int
	err   error
}

func (t *fakeOAuthSvcTx) WithTx(ctx context.Context, fn func(context.Context) error) error {
	t.calls++
	if t.err != nil {
		return t.err
	}
	return fn(ctx)
}

type oauthSvcFixture struct {
	svc      *OAuthService
	apps     *fakeOAuthSvcApps
	users    *fakeOAuthSvcUsers
	sessions *fakeOAuthSvcSessions
	requests *fakeOAuthSvcRequests
	codes    *fakeOAuthSvcCodes
	refresh  *fakeOAuthSvcRefresh
	tx       *fakeOAuthSvcTx
	keys     *fakeOAuthSvcKeys
	app      applicationdomain.Application
}

func oauthSvcTestUser(t *testing.T) identitydomain.User {
	t.Helper()
	verifiedAt := oauthSvcNow.Add(-time.Hour)
	user, err := identitydomain.NewUser(identitydomain.NewUserParams{
		ID: oauthSvcUserID, Email: "oauth-user@example.com", EmailVerifiedAt: &verifiedAt,
		DisplayName: "OAuth User", Status: identitydomain.UserActive,
		CreatedAt: oauthSvcNow, UpdatedAt: oauthSvcNow,
	})
	if err != nil {
		t.Fatalf("new oauth user: %v", err)
	}
	return user
}

func oauthSvcTestSession(t *testing.T) identityservice.SessionUser {
	t.Helper()
	return identityservice.SessionUser{
		Session: identitydomain.Session{
			ID: oauthSvcSessionID, UserID: oauthSvcUserID,
			AuthenticatedAt: oauthSvcNow.Add(-time.Minute),
		},
		User: oauthSvcTestUser(t),
	}
}

func oauthSvcTestClientParams() applicationdomain.NewApplicationParams {
	return applicationdomain.NewApplicationParams{
		AppID: oauthSvcAppID, Slug: "client-app", Name: "Client App", Status: applicationdomain.StatusActive,
		ClientType: applicationdomain.ClientConfidential, TokenEndpointAuthMethod: applicationdomain.AuthMethodBasic,
		RequirePKCE: false, AllowedGrantTypes: []string{"authorization_code", "refresh_token"},
		RedirectURIs: []string{oauthSvcRedirect}, PostLogoutRedirectURIs: []string{oauthSvcPostLogout},
		AllowedScopes: []string{"openid", "profile", "email", "offline_access"},
		ClaimPolicy:   applicationdomain.DefaultClaimPolicy(),
		CreatedAt:     oauthSvcNow, UpdatedAt: oauthSvcNow,
	}
}

func newOAuthSvcFixture(t *testing.T, mutate ...func(*applicationdomain.NewApplicationParams)) *oauthSvcFixture {
	t.Helper()
	params := oauthSvcTestClientParams()
	for _, fn := range mutate {
		if fn != nil {
			fn(&params)
		}
	}
	app, err := applicationdomain.NewApplication(params)
	if err != nil {
		t.Fatalf("new application: %v", err)
	}
	keys := &fakeOAuthSvcKeys{key: oauthSvcTestSigningKey(t)}
	fixture := &oauthSvcFixture{
		apps:     &fakeOAuthSvcApps{apps: map[string]applicationdomain.Application{app.AppID(): app}, authApp: app},
		users:    &fakeOAuthSvcUsers{users: map[string]identitydomain.User{oauthSvcUserID: oauthSvcTestUser(t)}},
		sessions: &fakeOAuthSvcSessions{currentErr: errors.New("no session")},
		requests: &fakeOAuthSvcRequests{requests: map[string]domain.AuthorizeRequest{}},
		codes:    &fakeOAuthSvcCodes{byHash: map[string]domain.AuthorizationCode{}, claims: map[string]string{}},
		refresh:  &fakeOAuthSvcRefresh{},
		tx:       &fakeOAuthSvcTx{},
		keys:     keys,
		app:      app,
	}
	svc, err := NewOAuthService(Options{
		Apps: fixture.apps, Sessions: fixture.sessions, Users: fixture.users,
		AuthorizeRequests: fixture.requests, Codes: fixture.codes, RefreshTokens: fixture.refresh,
		Tx: fixture.tx, Clock: clock.Fixed{At: oauthSvcNow}, Signer: platformcrypto.NewJWTSigner(keys),
		Keys: keys, Issuer: oauthSvcIssuer, Audience: oauthSvcAudience, AuthUIBaseURL: oauthSvcAuthUI,
		AuthCodeTTL: time.Minute, AccessTokenTTL: 10 * time.Minute, RefreshTokenTTL: 24 * time.Hour,
		AuthorizeRequestTTL: 10 * time.Minute,
	})
	if err != nil {
		t.Fatalf("new oauth service: %v", err)
	}
	fixture.svc = svc
	return fixture
}

func oauthSvcAuthorizeInput() AuthorizeInput {
	return AuthorizeInput{
		ClientID: oauthSvcAppID, RedirectURI: oauthSvcRedirect, ResponseType: "code",
		Scope: "openid offline_access email", State: "state-1",
	}
}

func oauthSvcOAuthError(t *testing.T, err error) *OAuthError {
	t.Helper()
	var oauthErr *OAuthError
	if !errors.As(err, &oauthErr) {
		t.Fatalf("err = %v, want *OAuthError", err)
	}
	return oauthErr
}

func oauthSvcRedirectCode(t *testing.T, redirect string) string {
	t.Helper()
	parsed, err := url.Parse(redirect)
	if err != nil {
		t.Fatalf("parse redirect: %v", err)
	}
	code := parsed.Query().Get("code")
	if code == "" {
		t.Fatalf("redirect %q has no code", redirect)
	}
	if state := parsed.Query().Get("state"); state != "state-1" {
		t.Fatalf("redirect state = %q, want state-1", state)
	}
	return code
}

func oauthSvcIssueTokenPair(t *testing.T, fixture *oauthSvcFixture, scope string) TokenResponse {
	t.Helper()
	fixture.sessions.currentErr = nil
	fixture.sessions.session = oauthSvcTestSession(t)
	input := oauthSvcAuthorizeInput()
	input.Scope = scope
	result, err := fixture.svc.Authorize(context.Background(), input, oauthSvcSessionRaw)
	if err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	code := oauthSvcRedirectCode(t, result.RedirectURL)
	response, err := fixture.svc.Token(context.Background(), TokenInput{
		GrantType: "authorization_code", Code: code, RedirectURI: oauthSvcRedirect,
		ClientID: oauthSvcAppID, ClientSecret: "client-secret", ClientAuthMethod: "client_secret_basic",
	})
	if err != nil {
		t.Fatalf("Token: %v", err)
	}
	return response
}

func TestNewOAuthServiceRequiresDependencies(t *testing.T) {
	fixture := newOAuthSvcFixture(t)
	base := Options{
		Apps: fixture.apps, Sessions: fixture.sessions, Users: fixture.users,
		AuthorizeRequests: fixture.requests, Codes: fixture.codes, RefreshTokens: fixture.refresh,
		Tx: fixture.tx, Signer: platformcrypto.NewJWTSigner(fixture.keys), Keys: fixture.keys,
		Issuer: oauthSvcIssuer, Audience: oauthSvcAudience, AuthUIBaseURL: oauthSvcAuthUI,
	}
	mutations := map[string]func(*Options){
		"apps":     func(o *Options) { o.Apps = nil },
		"sessions": func(o *Options) { o.Sessions = nil },
		"users":    func(o *Options) { o.Users = nil },
		"requests": func(o *Options) { o.AuthorizeRequests = nil },
		"codes":    func(o *Options) { o.Codes = nil },
		"tx":       func(o *Options) { o.Tx = nil },
		"signer":   func(o *Options) { o.Signer = nil },
		"keys":     func(o *Options) { o.Keys = nil },
		"issuer":   func(o *Options) { o.Issuer = "" },
		"auth ui":  func(o *Options) { o.AuthUIBaseURL = "" },
	}
	for name, mutate := range mutations {
		opts := base
		mutate(&opts)
		if _, err := NewOAuthService(opts); err == nil {
			t.Fatalf("NewOAuthService without %s must fail", name)
		}
	}
	svc, err := NewOAuthService(base)
	if err != nil {
		t.Fatalf("NewOAuthService: %v", err)
	}
	if svc.opts.AuthCodeTTL != 60*time.Second || svc.opts.AccessTokenTTL != 10*time.Minute ||
		svc.opts.RefreshTokenTTL != 14*24*time.Hour || svc.opts.AuthorizeRequestTTL != 10*time.Minute {
		t.Fatalf("default TTLs = %+v", svc.opts)
	}
}

func TestAuthorizeRejectsInvalidRequests(t *testing.T) {
	tests := []struct {
		name       string
		appMutate  func(*applicationdomain.NewApplicationParams)
		mutate     func(*AuthorizeInput)
		wantCode   string
		wantStatus int
	}{
		{"unknown client", nil, func(in *AuthorizeInput) { in.ClientID = oauthSvcOtherAppID }, "invalid_client", 400},
		{"inactive client", func(p *applicationdomain.NewApplicationParams) { p.Status = applicationdomain.StatusDisabled }, nil, "invalid_client", 400},
		{"unregistered redirect", nil, func(in *AuthorizeInput) { in.RedirectURI = "https://evil.example.com/callback" }, "invalid_request", 400},
		{"request object", nil, func(in *AuthorizeInput) { in.Request = "eyJhbGciOiJub25lIn0.e30." }, "request_not_supported", 302},
		{"request uri", nil, func(in *AuthorizeInput) { in.RequestURI = "https://client.example.com/request" }, "request_uri_not_supported", 302},
		{"response type", nil, func(in *AuthorizeInput) { in.ResponseType = "token" }, "unsupported_response_type", 302},
		{"missing pkce", func(p *applicationdomain.NewApplicationParams) { p.RequirePKCE = true }, nil, "invalid_request", 302},
		{"disallowed scope", nil, func(in *AuthorizeInput) { in.Scope = "openid admin" }, "invalid_scope", 302},
		{"unauthorized essential claim", nil, func(in *AuthorizeInput) {
			in.Claims = `{"id_token":{"email":{"essential":true}}}`
		}, "invalid_request", 302},
		{"invalid claims json", nil, func(in *AuthorizeInput) { in.Claims = `{"id_token":` }, "invalid_request", 302},
		{"none with login prompt", nil, func(in *AuthorizeInput) { in.Prompt = "none login" }, "invalid_request", 302},
		{"invalid max age", nil, func(in *AuthorizeInput) { in.MaxAge = "-1" }, "invalid_request", 302},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newOAuthSvcFixture(t, test.appMutate)
			input := oauthSvcAuthorizeInput()
			if test.mutate != nil {
				test.mutate(&input)
			}
			_, err := fixture.svc.Authorize(context.Background(), input, "")
			oauthErr := oauthSvcOAuthError(t, err)
			if oauthErr.Code != test.wantCode || oauthErr.Status != test.wantStatus {
				t.Fatalf("error = %+v, want code %q status %d", oauthErr, test.wantCode, test.wantStatus)
			}
			if test.wantStatus == 302 {
				if oauthErr.RedirectURL == "" || !strings.Contains(oauthErr.RedirectURL, "error="+test.wantCode) {
					t.Fatalf("redirect = %q, want error %s", oauthErr.RedirectURL, test.wantCode)
				}
			}
			if len(fixture.requests.requests) != 0 {
				t.Fatalf("rejected request was persisted: %+v", fixture.requests.requests)
			}
		})
	}
}

func TestAuthorizeStartsLoginOrIssuesCode(t *testing.T) {
	ctx := context.Background()
	t.Run("no session redirects to login", func(t *testing.T) {
		fixture := newOAuthSvcFixture(t)
		result, err := fixture.svc.Authorize(ctx, oauthSvcAuthorizeInput(), "")
		if err != nil {
			t.Fatalf("Authorize: %v", err)
		}
		if !strings.HasPrefix(result.RedirectURL, oauthSvcAuthUI+"/login?request_id=") {
			t.Fatalf("redirect = %q", result.RedirectURL)
		}
		if len(fixture.requests.requests) != 1 {
			t.Fatalf("requests = %+v", fixture.requests.requests)
		}
		for _, request := range fixture.requests.requests {
			if request.Status != domain.AuthorizePendingLogin || request.UserID != "" {
				t.Fatalf("request = %+v", request)
			}
		}
		if len(fixture.codes.byHash) != 0 {
			t.Fatalf("code issued without login: %+v", fixture.codes.byHash)
		}
	})
	t.Run("session issues authorization code", func(t *testing.T) {
		fixture := newOAuthSvcFixture(t)
		fixture.sessions.currentErr = nil
		fixture.sessions.session = oauthSvcTestSession(t)
		result, err := fixture.svc.Authorize(ctx, oauthSvcAuthorizeInput(), oauthSvcSessionRaw)
		if err != nil {
			t.Fatalf("Authorize: %v", err)
		}
		code := oauthSvcRedirectCode(t, result.RedirectURL)
		if code == "" || len(fixture.codes.byHash) != 1 {
			t.Fatalf("result=%+v codes=%d", result, len(fixture.codes.byHash))
		}
		if fixture.requests.requests[firstRequestID(fixture)].Status != domain.AuthorizeCompleted {
			t.Fatalf("request was not completed: %+v", fixture.requests.requests)
		}
	})
	t.Run("prompt none without session", func(t *testing.T) {
		fixture := newOAuthSvcFixture(t)
		input := oauthSvcAuthorizeInput()
		input.Prompt = "none"
		_, err := fixture.svc.Authorize(ctx, input, "")
		oauthErr := oauthSvcOAuthError(t, err)
		if oauthErr.Code != "login_required" || oauthErr.Status != 302 {
			t.Fatalf("error = %+v", oauthErr)
		}
	})
	t.Run("prompt login forces login even with session", func(t *testing.T) {
		fixture := newOAuthSvcFixture(t)
		fixture.sessions.currentErr = nil
		fixture.sessions.session = oauthSvcTestSession(t)
		input := oauthSvcAuthorizeInput()
		input.Prompt = "login"
		result, err := fixture.svc.Authorize(ctx, input, oauthSvcSessionRaw)
		if err != nil || !strings.Contains(result.RedirectURL, "/login?request_id=") {
			t.Fatalf("result=%+v err=%v", result, err)
		}
		if len(fixture.codes.byHash) != 0 {
			t.Fatalf("code issued despite forced login")
		}
	})
	t.Run("max age expires session", func(t *testing.T) {
		fixture := newOAuthSvcFixture(t)
		fixture.sessions.currentErr = nil
		fixture.sessions.session = oauthSvcTestSession(t)
		input := oauthSvcAuthorizeInput()
		input.MaxAge = "1"
		result, err := fixture.svc.Authorize(ctx, input, oauthSvcSessionRaw)
		if err != nil || !strings.Contains(result.RedirectURL, "/login?request_id=") {
			t.Fatalf("result=%+v err=%v", result, err)
		}
	})
	t.Run("invalid session token is treated as anonymous", func(t *testing.T) {
		fixture := newOAuthSvcFixture(t)
		result, err := fixture.svc.Authorize(ctx, oauthSvcAuthorizeInput(), "invalid-session")
		if err != nil || !strings.Contains(result.RedirectURL, "/login?request_id=") {
			t.Fatalf("result=%+v err=%v", result, err)
		}
	})
	t.Run("persistence failure returns server error", func(t *testing.T) {
		fixture := newOAuthSvcFixture(t)
		fixture.requests.createErr = errors.New("db down")
		_, err := fixture.svc.Authorize(ctx, oauthSvcAuthorizeInput(), "")
		oauthErr := oauthSvcOAuthError(t, err)
		if oauthErr.Code != "server_error" || oauthErr.Status != 500 {
			t.Fatalf("error = %+v", oauthErr)
		}
	})
	t.Run("request id triggers resume", func(t *testing.T) {
		fixture := newOAuthSvcFixture(t)
		input := oauthSvcAuthorizeInput()
		input.RequestID = "not-a-uuid"
		_, err := fixture.svc.Authorize(ctx, input, "")
		oauthErr := oauthSvcOAuthError(t, err)
		if oauthErr.Code != "invalid_request" || oauthErr.Status != 400 {
			t.Fatalf("error = %+v", oauthErr)
		}
	})
}

func firstRequestID(fixture *oauthSvcFixture) string {
	for id := range fixture.requests.requests {
		return id
	}
	return ""
}

func oauthSvcPendingRequest(fixture *oauthSvcFixture, expiresAt time.Time) domain.AuthorizeRequest {
	request := domain.AuthorizeRequest{
		ID: "019b0000-0000-7000-8000-000000000305", AppID: oauthSvcAppID, RedirectURI: oauthSvcRedirect,
		Scope: "openid", State: "state-1", Status: domain.AuthorizePendingLogin,
		CreatedAt: oauthSvcNow, ExpiresAt: expiresAt,
	}
	fixture.requests.requests[request.ID] = request
	return request
}

func TestResumeAuthorization(t *testing.T) {
	ctx := context.Background()
	t.Run("expired request is marked expired", func(t *testing.T) {
		fixture := newOAuthSvcFixture(t)
		request := oauthSvcPendingRequest(fixture, oauthSvcNow.Add(-time.Minute))
		_, err := fixture.svc.Authorize(ctx, AuthorizeInput{RequestID: request.ID}, "")
		oauthErr := oauthSvcOAuthError(t, err)
		if oauthErr.Code != "invalid_request" || oauthErr.Status != 302 {
			t.Fatalf("error = %+v", oauthErr)
		}
		if fixture.requests.requests[request.ID].Status != domain.AuthorizeExpired {
			t.Fatalf("request status = %q", fixture.requests.requests[request.ID].Status)
		}
	})
	t.Run("completed request is rejected", func(t *testing.T) {
		fixture := newOAuthSvcFixture(t)
		request := oauthSvcPendingRequest(fixture, oauthSvcNow.Add(time.Hour))
		request.Status = domain.AuthorizeCompleted
		fixture.requests.requests[request.ID] = request
		_, err := fixture.svc.Authorize(ctx, AuthorizeInput{RequestID: request.ID}, "")
		if oauthErr := oauthSvcOAuthError(t, err); oauthErr.Code != "invalid_request" || oauthErr.Status != 302 {
			t.Fatalf("error = %+v", oauthErr)
		}
	})
	t.Run("missing request is rejected", func(t *testing.T) {
		fixture := newOAuthSvcFixture(t)
		_, err := fixture.svc.Authorize(ctx, AuthorizeInput{RequestID: "019b0000-0000-7000-8000-000000000306"}, "")
		if oauthErr := oauthSvcOAuthError(t, err); oauthErr.Code != "invalid_request" || oauthErr.Status != 400 {
			t.Fatalf("error = %+v", oauthErr)
		}
	})
	t.Run("inactive app is rejected", func(t *testing.T) {
		fixture := newOAuthSvcFixture(t)
		request := oauthSvcPendingRequest(fixture, oauthSvcNow.Add(time.Hour))
		params := oauthSvcTestClientParams()
		params.Status = applicationdomain.StatusDisabled
		disabled, err := applicationdomain.NewApplication(params)
		if err != nil {
			t.Fatalf("new disabled app: %v", err)
		}
		fixture.apps.apps[disabled.AppID()] = disabled
		_, err = fixture.svc.Authorize(ctx, AuthorizeInput{RequestID: request.ID}, "")
		if oauthErr := oauthSvcOAuthError(t, err); oauthErr.Code != "invalid_client" || oauthErr.Status != 302 {
			t.Fatalf("error = %+v", oauthErr)
		}
	})
	t.Run("missing session returns to login", func(t *testing.T) {
		fixture := newOAuthSvcFixture(t)
		request := oauthSvcPendingRequest(fixture, oauthSvcNow.Add(time.Hour))
		result, err := fixture.svc.Authorize(ctx, AuthorizeInput{RequestID: request.ID}, "")
		if err != nil || !strings.Contains(result.RedirectURL, "/login?request_id=") {
			t.Fatalf("result=%+v err=%v", result, err)
		}
		if fixture.requests.requests[request.ID].Status != domain.AuthorizePendingLogin {
			t.Fatalf("request status = %q", fixture.requests.requests[request.ID].Status)
		}
	})
	t.Run("different session user is rejected", func(t *testing.T) {
		fixture := newOAuthSvcFixture(t)
		request := oauthSvcPendingRequest(fixture, oauthSvcNow.Add(time.Hour))
		request.UserID = "019b0000-0000-7000-8000-000000000399"
		fixture.requests.requests[request.ID] = request
		fixture.sessions.currentErr = nil
		fixture.sessions.session = oauthSvcTestSession(t)
		_, err := fixture.svc.Authorize(ctx, AuthorizeInput{RequestID: request.ID}, oauthSvcSessionRaw)
		if oauthErr := oauthSvcOAuthError(t, err); oauthErr.Code != "invalid_request" || !strings.Contains(oauthErr.Description, "does not match") {
			t.Fatalf("error = %+v", oauthErr)
		}
	})
	t.Run("disallowed scope is rejected", func(t *testing.T) {
		fixture := newOAuthSvcFixture(t)
		request := oauthSvcPendingRequest(fixture, oauthSvcNow.Add(time.Hour))
		request.Scope = "openid admin"
		fixture.requests.requests[request.ID] = request
		fixture.sessions.currentErr = nil
		fixture.sessions.session = oauthSvcTestSession(t)
		_, err := fixture.svc.Authorize(ctx, AuthorizeInput{RequestID: request.ID}, oauthSvcSessionRaw)
		if oauthErr := oauthSvcOAuthError(t, err); oauthErr.Code != "invalid_scope" || oauthErr.Status != 302 {
			t.Fatalf("error = %+v", oauthErr)
		}
	})
	t.Run("session resumes and issues code", func(t *testing.T) {
		fixture := newOAuthSvcFixture(t)
		request := oauthSvcPendingRequest(fixture, oauthSvcNow.Add(time.Hour))
		fixture.sessions.currentErr = nil
		fixture.sessions.session = oauthSvcTestSession(t)
		result, err := fixture.svc.Authorize(ctx, AuthorizeInput{RequestID: request.ID}, oauthSvcSessionRaw)
		if err != nil {
			t.Fatalf("Authorize resume: %v", err)
		}
		oauthSvcRedirectCode(t, result.RedirectURL)
		if len(fixture.codes.byHash) != 1 {
			t.Fatalf("codes = %d, want 1", len(fixture.codes.byHash))
		}
		if fixture.requests.requests[request.ID].Status != domain.AuthorizeCompleted {
			t.Fatalf("request status = %q", fixture.requests.requests[request.ID].Status)
		}
	})
}

func TestAuthorizationCodeRefreshAndUserInfoFlow(t *testing.T) {
	ctx := context.Background()
	fixture := newOAuthSvcFixture(t)
	fixture.sessions.currentErr = nil
	fixture.sessions.session = oauthSvcTestSession(t)
	input := oauthSvcAuthorizeInput()
	input.Scope = "openid profile email offline_access"
	result, err := fixture.svc.Authorize(ctx, input, oauthSvcSessionRaw)
	if err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	code := oauthSvcRedirectCode(t, result.RedirectURL)
	token, err := fixture.svc.Token(ctx, TokenInput{
		GrantType: "authorization_code", Code: code, RedirectURI: oauthSvcRedirect,
		ClientID: oauthSvcAppID, ClientSecret: "client-secret", ClientAuthMethod: "client_secret_basic",
	})
	if err != nil {
		t.Fatalf("Token: %v", err)
	}
	if token.AccessToken == "" || token.RefreshToken == "" || token.IDToken == "" || token.TokenType != "Bearer" {
		t.Fatalf("token = %+v", token)
	}
	if token.Scope != "openid profile email offline_access" {
		t.Fatalf("scope = %q", token.Scope)
	}
	access, err := fixture.svc.VerifyAccessToken(ctx, token.AccessToken)
	if err != nil {
		t.Fatalf("VerifyAccessToken: %v", err)
	}
	if access.SubjectID != oauthSvcUserID || access.SubjectType != "user" || access.ClientID != oauthSvcAppID {
		t.Fatalf("access = %+v", access)
	}

	refreshed, err := fixture.svc.Token(ctx, TokenInput{
		GrantType: "refresh_token", RefreshToken: token.RefreshToken,
		ClientID: oauthSvcAppID, ClientSecret: "client-secret", ClientAuthMethod: "client_secret_basic",
	})
	if err != nil {
		t.Fatalf("refresh Token: %v", err)
	}
	if refreshed.AccessToken == "" || refreshed.RefreshToken == "" || refreshed.RefreshToken == token.RefreshToken || refreshed.IDToken == "" {
		t.Fatalf("refreshed = %+v", refreshed)
	}
	if fixture.refresh.rotateCalls != 1 {
		t.Fatalf("rotate calls = %d, want 1", fixture.refresh.rotateCalls)
	}

	if _, err := fixture.svc.Token(ctx, TokenInput{
		GrantType: "refresh_token", RefreshToken: token.RefreshToken,
		ClientID: oauthSvcAppID, ClientSecret: "client-secret", ClientAuthMethod: "client_secret_basic",
	}); err == nil {
		t.Fatal("rotated refresh token reuse must fail")
	} else if oauthErr := oauthSvcOAuthError(t, err); oauthErr.Code != "invalid_grant" {
		t.Fatalf("reuse error = %+v", oauthErr)
	}
	if len(fixture.refresh.revokedFamilies) == 0 {
		t.Fatal("refresh token reuse must revoke the family")
	}

	userInfo, err := fixture.svc.UserInfo(ctx, refreshed.AccessToken)
	if err != nil {
		t.Fatalf("UserInfo: %v", err)
	}
	if userInfo["sub"] != oauthSvcUserID || userInfo["email"] != "oauth-user@example.com" || userInfo["email_verified"] != true {
		t.Fatalf("userinfo = %+v", userInfo)
	}
	if userInfo["name"] != "OAuth User" {
		t.Fatalf("userinfo name = %+v", userInfo["name"])
	}
}

func TestTokenRejectsInvalidClientsAndGrants(t *testing.T) {
	ctx := context.Background()
	tests := []struct {
		name       string
		appMutate  func(*applicationdomain.NewApplicationParams)
		fixture    func(*oauthSvcFixture)
		input      func(*TokenInput)
		wantCode   string
		wantStatus int
	}{
		{"missing client id", nil, nil, func(in *TokenInput) { in.ClientID = "" }, "invalid_client", 401},
		{"invalid client", nil, func(f *oauthSvcFixture) { f.apps.authErr = applicationdomain.ErrInvalidClient }, nil, "invalid_client", 401},
		{"client backend unavailable", nil, func(f *oauthSvcFixture) { f.apps.authErr = errors.New("db down") }, nil, "server_error", 500},
		{"unsupported grant", nil, nil, func(in *TokenInput) { in.GrantType = "password" }, "unsupported_grant_type", 400},
		{"code grant not allowed", func(p *applicationdomain.NewApplicationParams) {
			p.AllowedGrantTypes = []string{"client_credentials"}
		}, nil, nil, "unauthorized_client", 400},
		{"missing code", nil, nil, func(in *TokenInput) { in.Code = "" }, "invalid_request", 400},
		{"missing redirect", nil, nil, func(in *TokenInput) { in.RedirectURI = "" }, "invalid_request", 400},
		{"unknown code", nil, nil, nil, "invalid_grant", 400},
		{"reused code revokes refresh family", nil, func(f *oauthSvcFixture) {
			f.codes.consumeErr = domain.ErrCodeReused
			f.codes.consumeCode = domain.AuthorizationCode{ID: "code-1"}
		}, nil, "invalid_grant", 400},
		{"inactive user", nil, func(f *oauthSvcFixture) {
			f.codes.byHash[platformcrypto.HashToken("code-1")] = domain.AuthorizationCode{
				ID: "code-1", AppID: oauthSvcAppID, UserID: oauthSvcUserID,
				RedirectURI: oauthSvcRedirect, Scope: "openid", CreatedAt: oauthSvcNow,
			}
			user, err := identitydomain.NewUser(identitydomain.NewUserParams{
				ID: oauthSvcUserID, Email: "oauth-user@example.com", DisplayName: "OAuth User",
				Status: identitydomain.UserDisabled, CreatedAt: oauthSvcNow, UpdatedAt: oauthSvcNow,
			})
			if err != nil {
				panic(err)
			}
			f.users.users[oauthSvcUserID] = user
		}, nil, "invalid_grant", 400},
		{"signer unavailable", func(p *applicationdomain.NewApplicationParams) {
			p.AllowedGrantTypes = []string{"authorization_code", "refresh_token", "client_credentials"}
		}, func(f *oauthSvcFixture) { f.keys.current = errors.New("key store down") }, func(in *TokenInput) {
			in.GrantType = "client_credentials"
			in.ClientID = oauthSvcAppID
			in.Scope = "openid"
		}, "server_error", 500},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newOAuthSvcFixture(t, test.appMutate)
			if test.name == "code grant not allowed" {
				fixture.apps.authApp = fixture.app
			}
			input := TokenInput{
				GrantType: "authorization_code", Code: "code-1", RedirectURI: oauthSvcRedirect,
				ClientID: oauthSvcAppID, ClientSecret: "client-secret", ClientAuthMethod: "client_secret_basic",
			}
			if test.name == "unknown code" {
				fixture.codes.byHash["known"] = domain.AuthorizationCode{ID: "known"}
			}
			if test.name == "reused code revokes refresh family" || test.name == "unknown code" {
				input.Code = "code-1"
			}
			if test.input != nil {
				test.input(&input)
			}
			if test.fixture != nil {
				test.fixture(fixture)
			}
			_, err := fixture.svc.Token(ctx, input)
			oauthErr := oauthSvcOAuthError(t, err)
			if oauthErr.Code != test.wantCode || oauthErr.Status != test.wantStatus {
				t.Fatalf("error = %+v, want code %q status %d", oauthErr, test.wantCode, test.wantStatus)
			}
			if test.name == "reused code revokes refresh family" && len(fixture.refresh.revokedCodes) != 1 {
				t.Fatalf("revoked code ids = %+v", fixture.refresh.revokedCodes)
			}
		})
	}

	t.Run("offline access without refresh storage", func(t *testing.T) {
		fixture := newOAuthSvcFixture(t)
		raw := "raw-code-offline"
		fixture.codes.byHash[platformcrypto.HashToken(raw)] = domain.AuthorizationCode{
			ID: "code-offline", AppID: oauthSvcAppID, UserID: oauthSvcUserID,
			RedirectURI: oauthSvcRedirect, Scope: "openid offline_access", CreatedAt: oauthSvcNow,
		}
		fixture.svc.opts.RefreshTokens = nil
		_, err := fixture.svc.Token(ctx, TokenInput{
			GrantType: "authorization_code", Code: raw, RedirectURI: oauthSvcRedirect,
			ClientID: oauthSvcAppID, ClientSecret: "secret", ClientAuthMethod: "client_secret_basic",
		})
		if oauthErr := oauthSvcOAuthError(t, err); oauthErr.Code != "server_error" || oauthErr.Status != 500 {
			t.Fatalf("error = %+v", oauthErr)
		}
	})
}

func TestAuthorizationCodePKCEAndBindingChecks(t *testing.T) {
	ctx := context.Background()
	consumeCode := func(fixture *oauthSvcFixture, code domain.AuthorizationCode) {
		raw := "raw-code"
		code.CodeHash = platformcrypto.HashToken(raw)
		if code.AppID == "" {
			code.AppID = oauthSvcAppID
		}
		if code.RedirectURI == "" {
			code.RedirectURI = oauthSvcRedirect
		}
		if code.UserID == "" {
			code.UserID = oauthSvcUserID
		}
		if code.Scope == "" {
			code.Scope = "openid"
		}
		fixture.codes.byHash[code.CodeHash] = code
	}
	tokenInput := TokenInput{
		GrantType: "authorization_code", Code: "raw-code", RedirectURI: oauthSvcRedirect,
		ClientID: oauthSvcAppID, ClientSecret: "client-secret", ClientAuthMethod: "client_secret_basic",
	}
	tests := []struct {
		name      string
		appMutate func(*applicationdomain.NewApplicationParams)
		code      func() domain.AuthorizationCode
		input     func(*TokenInput)
		wantCode  string
	}{
		{"app mismatch", nil, func() domain.AuthorizationCode {
			return domain.AuthorizationCode{AppID: oauthSvcOtherAppID}
		}, nil, "invalid_grant"},
		{"redirect mismatch", nil, func() domain.AuthorizationCode {
			return domain.AuthorizationCode{RedirectURI: "https://client.example.com/other"}
		}, nil, "invalid_grant"},
		{"pkce verifier required", nil, func() domain.AuthorizationCode {
			return domain.AuthorizationCode{CodeChallenge: platformcrypto.PKCEChallengeS256("verifier"), CodeChallengeMethod: "S256"}
		}, nil, "invalid_request"},
		{"pkce verifier mismatch", nil, func() domain.AuthorizationCode {
			return domain.AuthorizationCode{CodeChallenge: platformcrypto.PKCEChallengeS256("verifier"), CodeChallengeMethod: "S256"}
		}, func(in *TokenInput) { in.CodeVerifier = "wrong" }, "invalid_grant"},
		{"pkce method unsupported", nil, func() domain.AuthorizationCode {
			return domain.AuthorizationCode{CodeChallenge: "challenge", CodeChallengeMethod: "plain"}
		}, func(in *TokenInput) { in.CodeVerifier = "verifier" }, "invalid_grant"},
		{"pkce required by client", func(p *applicationdomain.NewApplicationParams) { p.RequirePKCE = true }, func() domain.AuthorizationCode {
			return domain.AuthorizationCode{}
		}, nil, "invalid_grant"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newOAuthSvcFixture(t, test.appMutate)
			consumeCode(fixture, test.code())
			input := tokenInput
			if test.input != nil {
				test.input(&input)
			}
			_, err := fixture.svc.Token(ctx, input)
			oauthErr := oauthSvcOAuthError(t, err)
			if oauthErr.Code != test.wantCode {
				t.Fatalf("error = %+v, want %q", oauthErr, test.wantCode)
			}
		})
	}
}

func TestGrantTypeRejections(t *testing.T) {
	ctx := context.Background()
	fixture := newOAuthSvcFixture(t, func(p *applicationdomain.NewApplicationParams) {
		p.AllowedGrantTypes = []string{"authorization_code"}
	})
	if _, err := fixture.svc.Token(ctx, TokenInput{
		GrantType: "refresh_token", RefreshToken: "token",
		ClientID: oauthSvcAppID, ClientSecret: "secret", ClientAuthMethod: "client_secret_basic",
	}); err == nil {
		t.Fatal("refresh grant must be rejected without refresh_token grant type")
	} else if oauthErr := oauthSvcOAuthError(t, err); oauthErr.Code != "unauthorized_client" {
		t.Fatalf("refresh rejection error = %+v", oauthErr)
	}
	noStorage := newOAuthSvcFixture(t)
	noStorage.svc.opts.RefreshTokens = nil
	if _, err := noStorage.svc.Token(ctx, TokenInput{
		GrantType: "refresh_token", RefreshToken: "token",
		ClientID: oauthSvcAppID, ClientSecret: "secret", ClientAuthMethod: "client_secret_basic",
	}); err == nil {
		t.Fatal("refresh grant without storage must fail")
	} else if oauthErr := oauthSvcOAuthError(t, err); oauthErr.Code != "server_error" {
		t.Fatalf("missing refresh storage error = %+v", oauthErr)
	}

	fixture = newOAuthSvcFixture(t)
	if _, err := fixture.svc.Token(ctx, TokenInput{
		GrantType: "client_credentials", Scope: "openid",
		ClientID: oauthSvcAppID, ClientSecret: "secret", ClientAuthMethod: "client_secret_basic",
	}); err == nil {
		t.Fatal("client_credentials must be rejected when not allowed")
	}
	fixture = newOAuthSvcFixture(t, func(p *applicationdomain.NewApplicationParams) {
		p.AllowedGrantTypes = []string{"authorization_code", "client_credentials"}
	})
	for _, scope := range []string{"", "openid admin", "offline_access"} {
		if _, err := fixture.svc.Token(ctx, TokenInput{
			GrantType: "client_credentials", Scope: scope,
			ClientID: oauthSvcAppID, ClientSecret: "secret", ClientAuthMethod: "client_secret_basic",
		}); err == nil {
			t.Fatalf("client_credentials scope %q must be rejected", scope)
		}
	}
	token, err := fixture.svc.Token(ctx, TokenInput{
		GrantType: "client_credentials", Scope: "openid profile",
		ClientID: oauthSvcAppID, ClientSecret: "secret", ClientAuthMethod: "client_secret_basic",
	})
	if err != nil || token.AccessToken == "" || token.Scope != "openid profile" {
		t.Fatalf("client_credentials token = %+v, %v", token, err)
	}
	access, err := fixture.svc.VerifyAccessToken(ctx, token.AccessToken)
	if err != nil || access.SubjectType != "service" || access.SubjectID != oauthSvcAppID {
		t.Fatalf("service access = %+v, %v", access, err)
	}
}

func TestRefreshGrantFailures(t *testing.T) {
	ctx := context.Background()
	fixture := newOAuthSvcFixture(t)
	if _, err := fixture.svc.Token(ctx, TokenInput{
		GrantType: "refresh_token", RefreshToken: "",
		ClientID: oauthSvcAppID, ClientSecret: "secret", ClientAuthMethod: "client_secret_basic",
	}); err == nil {
		t.Fatal("missing refresh token must be rejected")
	} else if oauthErr := oauthSvcOAuthError(t, err); oauthErr.Code != "invalid_request" {
		t.Fatalf("missing refresh error = %+v", oauthErr)
	}

	// Unknown token.
	if _, err := fixture.svc.Token(ctx, TokenInput{
		GrantType: "refresh_token", RefreshToken: "missing",
		ClientID: oauthSvcAppID, ClientSecret: "secret", ClientAuthMethod: "client_secret_basic",
	}); err == nil {
		t.Fatal("unknown refresh token must be rejected")
	}

	raw := "refresh-raw"
	fixture.refresh.tokens = []domain.RefreshToken{{
		ID: "refresh-1", TokenHash: platformcrypto.HashToken(raw), FamilyID: "family-1",
		AppID: oauthSvcAppID, UserID: oauthSvcUserID, SessionID: oauthSvcSessionID,
		Scope: "openid", CreatedAt: oauthSvcNow.Add(-time.Hour), ExpiresAt: oauthSvcNow.Add(time.Hour),
	}}
	refreshInput := TokenInput{
		GrantType: "refresh_token", RefreshToken: raw,
		ClientID: oauthSvcAppID, ClientSecret: "secret", ClientAuthMethod: "client_secret_basic",
	}
	if _, err := fixture.svc.Token(ctx, refreshInput); err != nil {
		t.Fatalf("valid refresh token: %v", err)
	}

	tests := []struct {
		name     string
		mutate   func(*domain.RefreshToken, *fakeOAuthSvcRefresh)
		wantCode string
	}{
		{"app mismatch", func(t *domain.RefreshToken, _ *fakeOAuthSvcRefresh) { t.AppID = oauthSvcOtherAppID }, "invalid_grant"},
		{"revoked token", func(t *domain.RefreshToken, _ *fakeOAuthSvcRefresh) { revoked := oauthSvcNow; t.RevokedAt = &revoked }, "invalid_grant"},
		{"expired token", func(t *domain.RefreshToken, _ *fakeOAuthSvcRefresh) { t.ExpiresAt = oauthSvcNow.Add(-time.Minute) }, "invalid_grant"},
		{"rotated token reuse", func(t *domain.RefreshToken, _ *fakeOAuthSvcRefresh) { rotated := oauthSvcNow; t.RotatedAt = &rotated }, "invalid_grant"},
		{"rotate race", func(_ *domain.RefreshToken, r *fakeOAuthSvcRefresh) { r.rotateErr = domain.ErrRefreshTokenNotFound }, "invalid_grant"},
		{"rotate storage failure", func(_ *domain.RefreshToken, r *fakeOAuthSvcRefresh) { r.rotateErr = errors.New("db down") }, "server_error"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newOAuthSvcFixture(t)
			token := domain.RefreshToken{
				ID: "refresh-2", TokenHash: platformcrypto.HashToken("refresh-raw-2"), FamilyID: "family-2",
				AppID: oauthSvcAppID, UserID: oauthSvcUserID, SessionID: oauthSvcSessionID,
				Scope: "openid", CreatedAt: oauthSvcNow.Add(-time.Hour), ExpiresAt: oauthSvcNow.Add(time.Hour),
			}
			fixture.refresh.tokens = []domain.RefreshToken{token}
			if test.mutate != nil {
				test.mutate(&fixture.refresh.tokens[0], fixture.refresh)
			}
			_, err := fixture.svc.Token(ctx, TokenInput{
				GrantType: "refresh_token", RefreshToken: "refresh-raw-2",
				ClientID: oauthSvcAppID, ClientSecret: "secret", ClientAuthMethod: "client_secret_basic",
			})
			oauthErr := oauthSvcOAuthError(t, err)
			if oauthErr.Code != test.wantCode {
				t.Fatalf("error = %+v, want %q", oauthErr, test.wantCode)
			}
		})
	}

	t.Run("inactive user", func(t *testing.T) {
		fixture := newOAuthSvcFixture(t)
		fixture.refresh.tokens = []domain.RefreshToken{{
			ID: "refresh-3", TokenHash: platformcrypto.HashToken("refresh-raw-3"), FamilyID: "family-3",
			AppID: oauthSvcAppID, UserID: oauthSvcUserID, Scope: "openid",
			CreatedAt: oauthSvcNow.Add(-time.Hour), ExpiresAt: oauthSvcNow.Add(time.Hour),
		}}
		user, err := identitydomain.NewUser(identitydomain.NewUserParams{
			ID: oauthSvcUserID, Email: "oauth-user@example.com", DisplayName: "OAuth User",
			Status: identitydomain.UserDisabled, CreatedAt: oauthSvcNow, UpdatedAt: oauthSvcNow,
		})
		if err != nil {
			t.Fatalf("new disabled user: %v", err)
		}
		fixture.users.users[oauthSvcUserID] = user
		_, err = fixture.svc.Token(ctx, TokenInput{
			GrantType: "refresh_token", RefreshToken: "refresh-raw-3",
			ClientID: oauthSvcAppID, ClientSecret: "secret", ClientAuthMethod: "client_secret_basic",
		})
		if oauthErr := oauthSvcOAuthError(t, err); oauthErr.Code != "invalid_grant" {
			t.Fatalf("error = %+v", oauthErr)
		}
	})
}

func TestIntrospect(t *testing.T) {
	ctx := context.Background()
	fixture := newOAuthSvcFixture(t)
	pair := oauthSvcIssueTokenPair(t, fixture, "openid profile email offline_access")
	client := IntrospectInput{ClientID: oauthSvcAppID, ClientSecret: "secret", ClientAuthMethod: "client_secret_basic"}

	input := client
	input.Token = pair.AccessToken
	response, err := fixture.svc.Introspect(ctx, input)
	if err != nil || response["active"] != true || response["subject_type"] != "user" || response["client_id"] != oauthSvcAppID {
		t.Fatalf("access introspection = %+v, %v", response, err)
	}
	input = client
	input.Token = pair.RefreshToken
	input.TokenTypeHint = "refresh_token"
	response, err = fixture.svc.Introspect(ctx, input)
	if err != nil || response["active"] != true || response["token_type"] != "refresh_token" || response["sub"] != oauthSvcUserID {
		t.Fatalf("refresh introspection = %+v, %v", response, err)
	}
	input = client
	input.Token = ""
	if _, err := fixture.svc.Introspect(ctx, input); err == nil {
		t.Fatal("empty introspection token must fail")
	} else if oauthErr := oauthSvcOAuthError(t, err); oauthErr.Code != "invalid_request" {
		t.Fatalf("empty token error = %+v", oauthErr)
	}
	input = client
	input.Token = "invalid-token"
	response, err = fixture.svc.Introspect(ctx, input)
	if err != nil || response["active"] != false {
		t.Fatalf("invalid token introspection = %+v, %v", response, err)
	}
	input = client
	input.Token = pair.AccessToken
	input.ClientID = ""
	if _, err := fixture.svc.Introspect(ctx, input); err == nil {
		t.Fatal("introspection without client must fail")
	}
	// Token issued to another client must not introspect as active.
	otherParams := oauthSvcTestClientParams()
	otherParams.AppID = oauthSvcOtherAppID
	otherParams.Slug = "other-app"
	other, err := applicationdomain.NewApplication(otherParams)
	if err != nil {
		t.Fatalf("new other application: %v", err)
	}
	fixture.apps.authApp = other
	input = client
	input.Token = pair.AccessToken
	response, err = fixture.svc.Introspect(ctx, input)
	if err != nil || response["active"] != false {
		t.Fatalf("foreign client introspection = %+v, %v", response, err)
	}
}

func TestRevoke(t *testing.T) {
	ctx := context.Background()
	fixture := newOAuthSvcFixture(t)
	pair := oauthSvcIssueTokenPair(t, fixture, "openid email offline_access")
	client := RevokeInput{ClientID: oauthSvcAppID, ClientSecret: "secret", ClientAuthMethod: "client_secret_basic"}

	input := client
	input.Token = ""
	if err := fixture.svc.Revoke(ctx, input); err == nil {
		t.Fatal("empty revoke token must fail")
	}
	input.Token = pair.AccessToken
	if err := fixture.svc.Revoke(ctx, input); err != nil {
		t.Fatalf("revoking access token: %v", err)
	}
	if len(fixture.refresh.revokedFamilies) != 0 {
		t.Fatal("revoking an access token must not revoke refresh tokens")
	}
	input.Token = pair.RefreshToken
	if err := fixture.svc.Revoke(ctx, input); err != nil {
		t.Fatalf("revoking refresh token: %v", err)
	}
	if len(fixture.refresh.revokedFamilies) != 1 {
		t.Fatalf("revoked families = %+v", fixture.refresh.revokedFamilies)
	}
	input.Token = "unknown-token"
	if err := fixture.svc.Revoke(ctx, input); err != nil {
		t.Fatalf("revoking unknown token must be silent: %v", err)
	}
	fixture.apps.authErr = applicationdomain.ErrInvalidClient
	if err := fixture.svc.Revoke(ctx, input); err == nil {
		t.Fatal("revoke with invalid client must fail")
	}
}

func TestUserInfoErrors(t *testing.T) {
	ctx := context.Background()
	fixture := newOAuthSvcFixture(t)
	pair := oauthSvcIssueTokenPair(t, fixture, "openid profile email offline_access")
	if _, err := fixture.svc.UserInfo(ctx, ""); err == nil {
		t.Fatal("missing access token must fail")
	} else if oauthErr := oauthSvcOAuthError(t, err); oauthErr.Code != "invalid_token" || oauthErr.Status != 401 {
		t.Fatalf("missing token error = %+v", oauthErr)
	}
	if _, err := fixture.svc.UserInfo(ctx, "invalid-token"); err == nil {
		t.Fatal("invalid access token must fail")
	}
	// A service token cannot be used at the UserInfo endpoint.
	serviceFixture := newOAuthSvcFixture(t, func(p *applicationdomain.NewApplicationParams) {
		p.AllowedGrantTypes = []string{"authorization_code", "refresh_token", "client_credentials"}
	})
	serviceToken, err := serviceFixture.svc.Token(ctx, TokenInput{
		GrantType: "client_credentials", Scope: "openid",
		ClientID: oauthSvcAppID, ClientSecret: "secret", ClientAuthMethod: "client_secret_basic",
	})
	if err != nil {
		t.Fatalf("client credentials token: %v", err)
	}
	if _, err := fixture.svc.UserInfo(ctx, serviceToken.AccessToken); err == nil {
		t.Fatal("service token must not access userinfo")
	}
	// Access token without openid scope.
	noOpenID := oauthSvcIssueTokenPair(t, fixture, "profile email offline_access")
	if _, err := fixture.svc.UserInfo(ctx, noOpenID.AccessToken); err == nil {
		t.Fatal("token without openid scope must fail")
	}
	// User disabled after token issuance.
	disabled, err := identitydomain.NewUser(identitydomain.NewUserParams{
		ID: oauthSvcUserID, Email: "oauth-user@example.com", DisplayName: "OAuth User",
		Status: identitydomain.UserDisabled, CreatedAt: oauthSvcNow, UpdatedAt: oauthSvcNow,
	})
	if err != nil {
		t.Fatalf("new disabled user: %v", err)
	}
	fixture.users.users[oauthSvcUserID] = disabled
	if _, err := fixture.svc.UserInfo(ctx, pair.AccessToken); err == nil {
		t.Fatal("token for disabled user must fail")
	}
	fixture.users.users[oauthSvcUserID] = oauthSvcTestUser(t)
	// Claims lookup failure after access token verification.
	pair = oauthSvcIssueTokenPair(t, fixture, "openid profile email offline_access")
	fixture.codes.claimsErr = errors.New("claims unavailable")
	if _, err := fixture.svc.UserInfo(ctx, pair.AccessToken); err == nil {
		t.Fatal("userinfo must fail when claims request is unavailable")
	}
}

func TestLogout(t *testing.T) {
	ctx := context.Background()
	fixture := newOAuthSvcFixture(t)
	fixture.sessions.currentErr = nil
	fixture.sessions.session = oauthSvcTestSession(t)
	if _, err := fixture.svc.Logout(ctx, LogoutInput{}); err == nil {
		t.Fatal("logout without client id must fail")
	}
	if _, err := fixture.svc.Logout(ctx, LogoutInput{ClientID: "not-a-uuid"}); err == nil {
		t.Fatal("logout with unknown client must fail")
	}
	if _, err := fixture.svc.Logout(ctx, LogoutInput{
		ClientID: oauthSvcAppID, PostLogoutRedirectURI: "https://evil.example.com/logout",
	}); err == nil {
		t.Fatal("logout with unregistered redirect must fail")
	}
	redirect, err := fixture.svc.Logout(ctx, LogoutInput{
		ClientID: oauthSvcAppID, PostLogoutRedirectURI: oauthSvcPostLogout, State: "logout-state",
		SessionToken: oauthSvcSessionRaw,
	})
	if err != nil {
		t.Fatalf("Logout: %v", err)
	}
	if !strings.Contains(redirect, "state=logout-state") {
		t.Fatalf("logout redirect = %q", redirect)
	}
	if fixture.sessions.logoutCalls != 1 || len(fixture.refresh.revokedSessions) != 1 {
		t.Fatalf("logout calls=%d revoked sessions=%+v", fixture.sessions.logoutCalls, fixture.refresh.revokedSessions)
	}
	redirect, err = fixture.svc.Logout(ctx, LogoutInput{ClientID: oauthSvcAppID})
	if err != nil || redirect != "" {
		t.Fatalf("logout without redirect = %q, %v", redirect, err)
	}
	fixture.sessions.logoutErr = errors.New("logout unavailable")
	if _, err := fixture.svc.Logout(ctx, LogoutInput{ClientID: oauthSvcAppID, SessionToken: oauthSvcSessionRaw}); err == nil {
		t.Fatal("logout backend failure must be reported")
	}
}

func TestVerifyAccessTokenFailures(t *testing.T) {
	ctx := context.Background()
	fixture := newOAuthSvcFixture(t)
	pair := oauthSvcIssueTokenPair(t, fixture, "openid offline_access")
	if _, err := fixture.svc.VerifyAccessToken(ctx, "invalid-token"); err == nil {
		t.Fatal("invalid access token must fail")
	}
	// A token with missing required claims must be rejected after signature verification.
	signer := platformcrypto.NewJWTSigner(fixture.keys)
	claims := jwt.MapClaims{
		"iss": oauthSvcIssuer, "aud": oauthSvcAudience, "exp": oauthSvcNow.Add(time.Hour).Unix(),
		"client_id": oauthSvcAppID, "subject_type": "user",
	}
	raw, err := signer.Sign(ctx, claims)
	if err != nil {
		t.Fatalf("sign claims: %v", err)
	}
	if _, err := fixture.svc.VerifyAccessToken(ctx, raw); err == nil {
		t.Fatal("access token without subject must fail")
	}
	// Reused authorization code invalidates derived access tokens.
	fixture.codes.reused = true
	if _, err := fixture.svc.VerifyAccessToken(ctx, pair.AccessToken); err == nil {
		t.Fatal("access token derived from a reused code must fail")
	}
	fixture.codes.reused = false
	// Key lookup failures must be reported as invalid tokens.
	fixture.keys.find = errors.New("key unavailable")
	if _, err := fixture.svc.VerifyAccessToken(ctx, pair.AccessToken); err == nil {
		t.Fatal("token with unavailable signing key must fail")
	}
}

func TestUserInfoClaimsRequestErrors(t *testing.T) {
	ctx := context.Background()
	fixture := newOAuthSvcFixture(t, func(p *applicationdomain.NewApplicationParams) {
		p.ClaimPolicy = applicationdomain.ClaimPolicy{IDToken: []string{"name"}, UserInfo: []string{"name"}}
	})
	raw := "raw-code-userinfo"
	claimsRequest := `{"userinfo":{"email":{"essential":true}}}`
	fixture.codes.byHash[platformcrypto.HashToken(raw)] = domain.AuthorizationCode{
		ID: "code-userinfo", AppID: oauthSvcAppID, UserID: oauthSvcUserID,
		RedirectURI: oauthSvcRedirect, Scope: "openid email", Claims: claimsRequest, CreatedAt: oauthSvcNow,
	}
	fixture.codes.claims["code-userinfo"] = claimsRequest
	token, err := fixture.svc.Token(ctx, TokenInput{
		GrantType: "authorization_code", Code: raw, RedirectURI: oauthSvcRedirect,
		ClientID: oauthSvcAppID, ClientSecret: "secret", ClientAuthMethod: "client_secret_basic",
	})
	if err != nil {
		t.Fatalf("Token: %v", err)
	}
	_, err = fixture.svc.UserInfo(ctx, token.AccessToken)
	if err == nil {
		t.Fatal("essential email claim without policy authorization must fail")
	}
	if oauthErr := oauthSvcOAuthError(t, err); oauthErr.Code != "invalid_request" || oauthErr.Status != 400 {
		t.Fatalf("error = %+v", oauthErr)
	}
}

func TestIdTokenEssentialEmailRequiresAuthorization(t *testing.T) {
	ctx := context.Background()
	fixture := newOAuthSvcFixture(t, func(p *applicationdomain.NewApplicationParams) {
		p.ClaimPolicy = applicationdomain.ClaimPolicy{IDToken: []string{"name"}, UserInfo: []string{"name"}}
	})
	fixture.sessions.currentErr = nil
	fixture.sessions.session = oauthSvcTestSession(t)
	input := oauthSvcAuthorizeInput()
	input.Scope = "openid offline_access"
	input.Claims = `{"id_token":{"email":{"essential":true}}}`
	// Authorization rejects the unsupported essential claim before code issuance.
	if _, err := fixture.svc.Authorize(ctx, input, oauthSvcSessionRaw); err == nil {
		t.Fatal("authorize must reject essential id_token email")
	}
	// A code carrying the same claims request must fail at token issuance as well.
	raw := "raw-code-claims"
	fixture.codes.byHash[platformcrypto.HashToken(raw)] = domain.AuthorizationCode{
		ID: "code-claims", CodeHash: platformcrypto.HashToken(raw), AppID: oauthSvcAppID,
		UserID: oauthSvcUserID, RedirectURI: oauthSvcRedirect, Scope: "openid",
		Claims: `{"id_token":{"email":{"essential":true}}}`, CreatedAt: oauthSvcNow,
	}
	_, err := fixture.svc.Token(ctx, TokenInput{
		GrantType: "authorization_code", Code: raw, RedirectURI: oauthSvcRedirect,
		ClientID: oauthSvcAppID, ClientSecret: "secret", ClientAuthMethod: "client_secret_basic",
	})
	if err == nil {
		t.Fatal("token issuance must reject essential id_token email")
	}
	if oauthErr := oauthSvcOAuthError(t, err); oauthErr.Code != "invalid_request" || oauthErr.Status != 400 {
		t.Fatalf("error = %+v", oauthErr)
	}
}

func TestOAuthHelperParsing(t *testing.T) {
	if force, none, err := parsePrompt("none"); err != nil || force || !none {
		t.Fatalf("parsePrompt(none) = %v %v %v", force, none, err)
	}
	if force, none, err := parsePrompt("login"); err != nil || !force || none {
		t.Fatalf("parsePrompt(login) = %v %v %v", force, none, err)
	}
	if force, none, err := parsePrompt("consent login"); err != nil || !force || none {
		t.Fatalf("parsePrompt(consent login) = %v %v %v", force, none, err)
	}
	if _, _, err := parsePrompt("none consent"); err == nil {
		t.Fatal("prompt=none with other values must fail")
	}
	if duration, err := parseMaxAge(" 30 "); err != nil || *duration != 30*time.Second {
		t.Fatalf("parseMaxAge(30) = %v, %v", duration, err)
	}
	if duration, err := parseMaxAge(""); err != nil || duration != nil {
		t.Fatalf("parseMaxAge(empty) = %v, %v", duration, err)
	}
	if _, err := parseMaxAge("abc"); err == nil {
		t.Fatal("non numeric max_age must fail")
	}
	if err := validatePKCE("", "", false); err != nil {
		t.Fatalf("optional pkce: %v", err)
	}
	if err := validatePKCE("", "", true); err == nil {
		t.Fatal("required pkce without challenge must fail")
	}
	if err := validatePKCE("challenge", "S256", true); err != nil {
		t.Fatalf("valid pkce: %v", err)
	}
	if err := validatePKCE("", "S256", false); err == nil {
		t.Fatal("pkce method without challenge must fail")
	}
	if err := validatePKCE("challenge", "plain", false); err == nil {
		t.Fatal("non S256 pkce method must fail")
	}
}
