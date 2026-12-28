// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: OAuth token and endpoint failure-branch coverage tests
// +----------------------------------------------------------------------
package service

import (
	"context"
	"errors"
	"testing"
	"time"

	applicationdomain "github.com/darkerjoe/lioniam/application/domain"
	identitydomain "github.com/darkerjoe/lioniam/identity/domain"
	"github.com/darkerjoe/lioniam/oauth/domain"
	platformcrypto "github.com/darkerjoe/lioniam/platform/crypto"
	"github.com/golang-jwt/jwt/v5"
)

func TestOAuthVerifyAccessTokenBranchCoverage(t *testing.T) {
	ctx := context.Background()
	fixture := newOAuthSvcFixture(t)
	pair := oauthSvcIssueTokenPair(t, fixture, "openid offline_access")
	fixture.apps.findErr = errors.New("app lookup failed")
	if _, err := fixture.svc.VerifyAccessToken(ctx, pair.AccessToken); err == nil {
		t.Fatal("token with failed app lookup must fail")
	}
	fixture.apps.findErr = nil
	fixture.codes.reusedErr = errors.New("reuse check failed")
	if _, err := fixture.svc.VerifyAccessToken(ctx, pair.AccessToken); err == nil {
		t.Fatal("token with failed reuse check must fail")
	}
	fixture.codes.reusedErr = nil
	disabled, err := identitydomain.NewUser(identitydomain.NewUserParams{
		ID: oauthSvcUserID, Email: "oauth-user@example.com", DisplayName: "OAuth User",
		Status: identitydomain.UserDisabled, CreatedAt: oauthSvcNow, UpdatedAt: oauthSvcNow,
	})
	if err != nil {
		t.Fatalf("new disabled user: %v", err)
	}
	fixture.users.users[oauthSvcUserID] = disabled
	if _, err := fixture.svc.VerifyAccessToken(ctx, pair.AccessToken); err == nil {
		t.Fatal("token for disabled user must fail")
	}
	fixture.users.users[oauthSvcUserID] = oauthSvcTestUser(t)

	claims := jwt.MapClaims{
		"iss": oauthSvcIssuer, "aud": oauthSvcAudience, "exp": oauthSvcNow.Add(time.Hour).Unix(),
		"sub": oauthSvcUserID, "subject_type": "user",
	}
	raw, err := fixture.svc.opts.Signer.Sign(ctx, claims)
	if err != nil {
		t.Fatalf("sign missing-client token: %v", err)
	}
	if _, err := fixture.svc.VerifyAccessToken(ctx, raw); err == nil {
		t.Fatal("token without client id must fail")
	}
	claims["client_id"] = oauthSvcAppID
	token := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	raw, err = token.SignedString(fixture.keys.key.Signer)
	if err != nil {
		t.Fatalf("sign missing-kid token: %v", err)
	}
	if _, err := fixture.svc.VerifyAccessToken(ctx, raw); err == nil {
		t.Fatal("token without key id must fail")
	}
	token.Header["kid"] = fixture.keys.key.KID
	raw, err = token.SignedString(fixture.keys.key.Signer)
	if err != nil {
		t.Fatalf("sign algorithm-mismatch token: %v", err)
	}
	fixture.keys.key.Algorithm = "RS256"
	if _, err := fixture.svc.VerifyAccessToken(ctx, raw); err == nil {
		t.Fatal("token with mismatched signing algorithm must fail")
	}
	fixture.keys.key.Algorithm = "ES256"
}

func TestOAuthIntrospectAndUserInfoBranchCoverage(t *testing.T) {
	ctx := context.Background()
	fixture := newOAuthSvcFixture(t, func(p *applicationdomain.NewApplicationParams) {
		p.AllowedGrantTypes = []string{"authorization_code", "refresh_token", "client_credentials"}
	})
	serviceToken, err := fixture.svc.Token(ctx, TokenInput{
		GrantType: "client_credentials", Scope: "openid",
		ClientID: oauthSvcAppID, ClientSecret: "secret", ClientAuthMethod: "client_secret_basic",
	})
	if err != nil {
		t.Fatalf("service token: %v", err)
	}
	response, err := fixture.svc.Introspect(ctx, IntrospectInput{
		Token: serviceToken.AccessToken, ClientID: oauthSvcAppID, ClientSecret: "secret", ClientAuthMethod: "client_secret_basic",
	})
	if err != nil || response["active"] != true || response["subject_type"] != "service" {
		t.Fatalf("service introspection = %+v, %v", response, err)
	}
	claims := jwt.MapClaims{
		"iss": oauthSvcIssuer, "aud": oauthSvcAudience, "exp": oauthSvcNow.Add(time.Hour).Unix(),
		"sub": "unknown-subject", "subject_type": "unknown", "client_id": oauthSvcAppID, "scope": "openid",
	}
	raw, err := fixture.svc.opts.Signer.Sign(ctx, claims)
	if err != nil {
		t.Fatalf("sign unknown subject token: %v", err)
	}
	response, err = fixture.svc.Introspect(ctx, IntrospectInput{
		Token: raw, ClientID: oauthSvcAppID, ClientSecret: "secret", ClientAuthMethod: "client_secret_basic",
	})
	if err != nil || response["active"] != false {
		t.Fatalf("unknown subject introspection = %+v, %v", response, err)
	}

	pair := oauthSvcIssueTokenPair(t, fixture, "openid email offline_access")
	fixture.apps.findErr = errors.New("app lookup failed")
	if _, err := fixture.svc.UserInfo(ctx, pair.AccessToken); err == nil {
		t.Fatal("userinfo with failed app lookup must fail")
	}
	fixture.apps.findErr = nil

	essential := newOAuthSvcFixture(t, func(p *applicationdomain.NewApplicationParams) {
		p.ClaimPolicy = applicationdomain.ClaimPolicy{
			IDToken: []string{"name"}, UserInfo: []string{"name", "email"},
		}
	})
	unverified, err := identitydomain.NewUser(identitydomain.NewUserParams{
		ID: oauthSvcUserID, Email: "oauth-user@example.com", DisplayName: "OAuth User",
		Status: identitydomain.UserActive, CreatedAt: oauthSvcNow, UpdatedAt: oauthSvcNow,
	})
	if err != nil {
		t.Fatalf("new unverified user: %v", err)
	}
	essential.users.users[oauthSvcUserID] = unverified
	raw = "raw-code-essential-email"
	essential.codes.byHash[platformcrypto.HashToken(raw)] = domain.AuthorizationCode{
		ID: "code-essential-email", CodeHash: platformcrypto.HashToken(raw), AppID: oauthSvcAppID,
		UserID: oauthSvcUserID, RedirectURI: oauthSvcRedirect, Scope: "openid email",
		Claims: `{"userinfo":{"email":{"essential":true}}}`, CreatedAt: oauthSvcNow,
	}
	essential.codes.claims["code-essential-email"] = `{"userinfo":{"email":{"essential":true}}}`
	issued, err := essential.svc.Token(ctx, TokenInput{
		GrantType: "authorization_code", Code: raw, RedirectURI: oauthSvcRedirect,
		ClientID: oauthSvcAppID, ClientSecret: "secret", ClientAuthMethod: "client_secret_basic",
	})
	if err != nil {
		t.Fatalf("token with essential userinfo email: %v", err)
	}
	if _, err := essential.svc.UserInfo(ctx, issued.AccessToken); err == nil {
		t.Fatal("userinfo with unavailable essential email must fail")
	}
}

func TestOAuthTokenIssueBranchCoverage(t *testing.T) {
	ctx := context.Background()
	fixture := newOAuthSvcFixture(t, func(p *applicationdomain.NewApplicationParams) {
		p.ClaimPolicy = applicationdomain.ClaimPolicy{
			IDToken: []string{"name", "email"}, UserInfo: []string{"name", "email"},
		}
	})
	unverified, err := identitydomain.NewUser(identitydomain.NewUserParams{
		ID: oauthSvcUserID, Email: "oauth-user@example.com", DisplayName: "OAuth User",
		Status: identitydomain.UserActive, CreatedAt: oauthSvcNow, UpdatedAt: oauthSvcNow,
	})
	if err != nil {
		t.Fatalf("new unverified user: %v", err)
	}
	fixture.users.users[oauthSvcUserID] = unverified
	raw := "raw-code-unverified-email"
	fixture.codes.byHash[platformcrypto.HashToken(raw)] = domain.AuthorizationCode{
		ID: "code-unverified-email", CodeHash: platformcrypto.HashToken(raw), AppID: oauthSvcAppID,
		UserID: oauthSvcUserID, RedirectURI: oauthSvcRedirect, Scope: "openid email",
		Claims: `{"id_token":{"email":{"essential":true}}}`, CreatedAt: oauthSvcNow,
	}
	if _, err := fixture.svc.Token(ctx, TokenInput{
		GrantType: "authorization_code", Code: raw, RedirectURI: oauthSvcRedirect,
		ClientID: oauthSvcAppID, ClientSecret: "secret", ClientAuthMethod: "client_secret_basic",
	}); err == nil {
		t.Fatal("token with unavailable essential id_token email must fail")
	}
	raw = "raw-code-invalid-claims"
	fixture.codes.byHash[platformcrypto.HashToken(raw)] = domain.AuthorizationCode{
		ID: "code-invalid-claims", CodeHash: platformcrypto.HashToken(raw), AppID: oauthSvcAppID,
		UserID: oauthSvcUserID, RedirectURI: oauthSvcRedirect, Scope: "openid", Claims: `{`, CreatedAt: oauthSvcNow,
	}
	if _, err := fixture.svc.Token(ctx, TokenInput{
		GrantType: "authorization_code", Code: raw, RedirectURI: oauthSvcRedirect,
		ClientID: oauthSvcAppID, ClientSecret: "secret", ClientAuthMethod: "client_secret_basic",
	}); err == nil {
		t.Fatal("token with invalid claims request must fail")
	}
	rawToken, refresh, err := fixture.svc.newRefreshToken(oauthSvcAppID, oauthSvcUserID, "session-1", "openid", "", oauthSvcNow, "", oauthSvcNow)
	if err != nil || rawToken == "" || refresh.FamilyID == "" || refresh.TokenHash == "" {
		t.Fatalf("new refresh token with generated family = %q %+v, %v", rawToken, refresh, err)
	}
	_, familyToken, err := fixture.svc.newRefreshToken(oauthSvcAppID, oauthSvcUserID, "session-1", "openid", "", oauthSvcNow, "family-1", oauthSvcNow)
	if err != nil || familyToken.FamilyID != "family-1" {
		t.Fatalf("new refresh token with existing family = %+v, %v", familyToken, err)
	}
	if claimInt64(jwt.MapClaims{"f": float64(42), "i": int64(7)}, "f") != 42 ||
		claimInt64(jwt.MapClaims{"i": int64(7)}, "i") != 7 || claimInt64(jwt.MapClaims{}, "missing") != 0 {
		t.Fatal("claimInt64 conversion failed")
	}
}
