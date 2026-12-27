// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM application/domain/application_test
// +----------------------------------------------------------------------
package domain

import (
	"strings"
	"testing"
	"time"

	platformdomain "github.com/darkerjoe/lioniam/platform/domain"
)

var (
	testNow      = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	testAppID    = "019b0000-0000-7000-8000-000000000010"
	testUserID   = "019b0000-0000-7000-8000-000000000011"
	testRedirect = "https://client.example.com/callback"
)

func validApplicationParams() NewApplicationParams {
	return NewApplicationParams{
		AppID: testAppID, Slug: "test-app", Name: "Test App", Status: StatusActive,
		ClientType: ClientConfidential, TokenEndpointAuthMethod: AuthMethodBasic, RequirePKCE: true,
		AllowedGrantTypes: []string{"authorization_code", "refresh_token"},
		RedirectURIs:      []string{testRedirect}, AllowedScopes: []string{"openid", "profile"},
		ClaimPolicy: DefaultClaimPolicy(), CreatedByUserID: testUserID,
		CreatedAt: testNow, UpdatedAt: testNow,
	}
}

func requireValidationCode(t *testing.T, err error, code string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected validation error %q, got nil", code)
	}
	domainErr, ok := platformdomain.As(err)
	if !ok || domainErr.Kind != platformdomain.KindValidation || domainErr.Code != code {
		t.Fatalf("error = %v, want validation %q", err, code)
	}
}

func TestNewApplicationInvariants(t *testing.T) {
	valid := validApplicationParams()
	if _, err := NewApplication(valid); err != nil {
		t.Fatalf("valid application: %v", err)
	}

	tests := []struct {
		name   string
		mutate func(*NewApplicationParams)
		code   string
	}{
		{
			name: "public with secret auth",
			mutate: func(p *NewApplicationParams) {
				p.ClientType = ClientPublic
				p.TokenEndpointAuthMethod = AuthMethodBasic
			},
			code: "application.public_client.auth_method",
		},
		{
			name: "public without PKCE",
			mutate: func(p *NewApplicationParams) {
				p.ClientType = ClientPublic
				p.TokenEndpointAuthMethod = AuthMethodNone
				p.RequirePKCE = false
			},
			code: "application.public_client.pkce_required",
		},
		{
			name: "public with client credentials",
			mutate: func(p *NewApplicationParams) {
				p.ClientType = ClientPublic
				p.TokenEndpointAuthMethod = AuthMethodNone
				p.AllowedGrantTypes = []string{"authorization_code", "client_credentials"}
			},
			code: "application.public_client.grant_type",
		},
		{
			name: "empty grant types",
			mutate: func(p *NewApplicationParams) {
				p.AllowedGrantTypes = nil
			},
			code: "application.grant_types.empty",
		},
		{
			name: "invalid grant type",
			mutate: func(p *NewApplicationParams) {
				p.AllowedGrantTypes = []string{"implicit"}
			},
			code: "application.grant_type.invalid",
		},
		{
			name: "duplicate grant types",
			mutate: func(p *NewApplicationParams) {
				p.AllowedGrantTypes = []string{"authorization_code", "authorization_code"}
			},
			code: "application.grant_type.duplicate",
		},
		{
			name: "refresh without authorization code",
			mutate: func(p *NewApplicationParams) {
				p.AllowedGrantTypes = []string{"refresh_token"}
			},
			code: "application.refresh_requires_auth_code",
		},
		{
			name: "auth code without redirect",
			mutate: func(p *NewApplicationParams) {
				p.RedirectURIs = nil
			},
			code: "application.redirect_uri.required",
		},
		{
			name: "duplicate redirect",
			mutate: func(p *NewApplicationParams) {
				p.RedirectURIs = []string{testRedirect, testRedirect}
			},
			code: "application.redirect_uri.duplicate",
		},
		{
			name: "redirect with fragment",
			mutate: func(p *NewApplicationParams) {
				p.RedirectURIs = []string{testRedirect + "#fragment"}
			},
			code: "application.redirect_uri.invalid",
		},
		{
			name: "non loopback http redirect",
			mutate: func(p *NewApplicationParams) {
				p.RedirectURIs = []string{"http://client.example.com/callback"}
			},
			code: "application.redirect_uri.https_required",
		},
		{
			name: "empty scopes",
			mutate: func(p *NewApplicationParams) {
				p.AllowedScopes = nil
			},
			code: "application.scopes.empty",
		},
		{
			name: "duplicate scopes",
			mutate: func(p *NewApplicationParams) {
				p.AllowedScopes = []string{"openid", "openid"}
			},
			code: "application.scope.duplicate",
		},
		{
			name: "reserved slug",
			mutate: func(p *NewApplicationParams) {
				p.Slug = "admin"
			},
			code: "application.slug.reserved",
		},
		{
			name: "invalid slug",
			mutate: func(p *NewApplicationParams) {
				p.Slug = "Bad_Slug"
			},
			code: "application.slug.invalid",
		},
	}
	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			params := validApplicationParams()
			testCase.mutate(&params)
			_, err := NewApplication(params)
			requireValidationCode(t, err, testCase.code)
		})
	}
}

func TestNewApplicationSystemBypassesClientRules(t *testing.T) {
	params := NewApplicationParams{
		AppID: testAppID, Slug: "iam", Name: "LionIAM", Status: StatusActive, IsSystem: true,
		CreatedAt: testNow, UpdatedAt: testNow,
	}
	if _, err := NewApplication(params); err != nil {
		t.Fatalf("system application: %v", err)
	}
}

func TestApplicationDefensiveCopies(t *testing.T) {
	params := validApplicationParams()
	params.AllowedScopes = []string{"openid", "profile"}
	params.ClaimPolicy = DefaultClaimPolicy()
	app, err := NewApplication(params)
	if err != nil {
		t.Fatalf("new application: %v", err)
	}
	params.AllowedScopes[0] = "admin"
	params.ClaimPolicy.UserInfo[0] = "email"
	if app.HasScope("admin") {
		t.Fatal("application scopes share caller slice")
	}
	if app.ClaimPolicy().UserInfo[0] != "name" {
		t.Fatal("application claim policy shares caller slices")
	}

	scopes := app.AllowedScopes()
	scopes[0] = "admin"
	if app.HasScope("admin") {
		t.Fatal("application getter returned shared scope slice")
	}
	claims := app.ClaimPolicy()
	claims.UserInfo[0] = "email"
	if app.ClaimPolicy().UserInfo[0] != "name" {
		t.Fatal("application getter returned shared claim policy slice")
	}
}

func TestApplicationStateTransitions(t *testing.T) {
	app, err := NewApplication(validApplicationParams())
	if err != nil {
		t.Fatalf("new application: %v", err)
	}
	next := testNow.Add(time.Hour)
	disabled, err := app.Disable(next)
	if err != nil || disabled.Status() != StatusDisabled || !disabled.UpdatedAt().Equal(next) {
		t.Fatalf("disable application: status=%s err=%v", disabled.Status(), err)
	}
	enabled, err := disabled.Enable(next.Add(time.Hour))
	if err != nil || enabled.Status() != StatusActive {
		t.Fatalf("enable application: status=%s err=%v", enabled.Status(), err)
	}

	system, err := NewApplication(NewApplicationParams{
		AppID: testAppID, Slug: "iam", Name: "LionIAM", Status: StatusActive, IsSystem: true,
		CreatedAt: testNow, UpdatedAt: testNow,
	})
	if err != nil {
		t.Fatalf("system application: %v", err)
	}
	if _, err := system.Disable(next); err == nil {
		t.Fatal("system application must not be disabled")
	}
}

func TestApplicationUpdateKeepsIdentityFields(t *testing.T) {
	app, err := NewApplication(validApplicationParams())
	if err != nil {
		t.Fatalf("new application: %v", err)
	}
	updated, err := app.Update(ApplicationUpdate{
		Name: "Updated App", TokenEndpointAuthMethod: AuthMethodPost, RequirePKCE: true,
		AllowedGrantTypes: []string{"authorization_code"}, RedirectURIs: []string{testRedirect},
		AllowedScopes: []string{"openid"}, ClaimPolicy: ClaimPolicy{},
		Branding: Branding{DisplayName: "Updated"}, UpdatedAt: testNow.Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("update application: %v", err)
	}
	if updated.Name() != "Updated App" || updated.Slug() != "test-app" || updated.Status() != StatusActive ||
		updated.ClientType() != ClientConfidential {
		t.Fatalf("unexpected updated application identity: %+v", updated)
	}
	if updated.TokenEndpointAuthMethod() != AuthMethodPost || updated.RequirePKCE() != true {
		t.Fatalf("unexpected updated auth settings: %+v", updated)
	}
}

func TestBrandingValidation(t *testing.T) {
	branding, err := ParseBranding([]byte(`{"display_name":"Demo","primary_color":"#123456"}`))
	if err != nil || branding.DisplayName != "Demo" || branding.PrimaryColor != "#123456" {
		t.Fatalf("parse branding: %+v err=%v", branding, err)
	}
	if _, err := ParseBranding([]byte(`{"unknown":"x"}`)); err == nil {
		t.Fatal("unknown branding field must be rejected")
	}
	if _, err := ParseBranding([]byte(`{"display_name":"` + strings.Repeat("x", 5000) + `"}`)); err == nil {
		t.Fatal("oversized branding must be rejected")
	}
}
