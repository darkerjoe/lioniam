// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: oauth/service enrollment code tests
// +----------------------------------------------------------------------
package service

import (
	"context"
	"testing"

	applicationdomain "github.com/darkerjoe/lioniam/application/domain"
	platformcrypto "github.com/darkerjoe/lioniam/platform/crypto"
)

func TestIssueEnrollmentCodeCanBeExchangedWithPKCE(t *testing.T) {
	fixture := newOAuthSvcFixture(t)
	verifier := "enrollment-verifier-0123456789abcdefghijklmnopqrstuvwxyz"
	challenge := platformcrypto.PKCEChallengeS256(verifier)
	issued, err := fixture.svc.IssueEnrollmentCode(context.Background(), EnrollmentCodeInput{
		AppID: oauthSvcAppID, UserID: oauthSvcUserID, RedirectURI: oauthSvcRedirect,
		Scope: "openid profile", CodeChallenge: challenge, CodeChallengeMethod: "S256",
	})
	if err != nil {
		t.Fatalf("IssueEnrollmentCode: %v", err)
	}
	if issued.Code == "" || issued.RedirectURI != oauthSvcRedirect {
		t.Fatalf("issued = %+v", issued)
	}
	tokens, err := fixture.svc.Token(context.Background(), TokenInput{
		GrantType: "authorization_code", Code: issued.Code, RedirectURI: oauthSvcRedirect,
		CodeVerifier: verifier, ClientID: oauthSvcAppID, ClientSecret: "client-secret",
		ClientAuthMethod: "client_secret_basic",
	})
	if err != nil {
		t.Fatalf("Token: %v", err)
	}
	if tokens.AccessToken == "" || tokens.IDToken == "" {
		t.Fatalf("tokens = %+v", tokens)
	}
	if _, err := fixture.svc.IssueEnrollmentCode(context.Background(), EnrollmentCodeInput{
		AppID: oauthSvcAppID, UserID: oauthSvcUserID, RedirectURI: "https://evil.example/callback",
	}); err == nil {
		t.Fatal("unregistered redirect_uri must fail")
	}
}

func TestIssueEnrollmentCodeRejectsInvalidRequests(t *testing.T) {
	fixture := newOAuthSvcFixture(t)
	base := EnrollmentCodeInput{
		AppID: oauthSvcAppID, UserID: oauthSvcUserID, RedirectURI: oauthSvcRedirect, Scope: "openid profile",
	}
	missingUser := base
	missingUser.UserID = "019b0000-0000-7000-8000-000000000399"
	if _, err := fixture.svc.IssueEnrollmentCode(context.Background(), missingUser); err == nil {
		t.Fatal("missing user must fail")
	}
	badScope := base
	badScope.Scope = "admin"
	if _, err := fixture.svc.IssueEnrollmentCode(context.Background(), badScope); err == nil {
		t.Fatal("unauthorized scope must fail")
	}
	unknownApp := base
	unknownApp.AppID = "019b0000-0000-7000-8000-000000000398"
	if _, err := fixture.svc.IssueEnrollmentCode(context.Background(), unknownApp); err == nil {
		t.Fatal("unknown app must fail")
	}
	badPKCE := base
	badPKCE.CodeChallenge = "challenge"
	badPKCE.CodeChallengeMethod = "plain"
	if _, err := fixture.svc.IssueEnrollmentCode(context.Background(), badPKCE); err == nil {
		t.Fatal("unsupported PKCE method must fail")
	}
	noCodeGrant := newOAuthSvcFixture(t, func(params *applicationdomain.NewApplicationParams) {
		params.AllowedGrantTypes = []string{"client_credentials"}
		params.RedirectURIs = []string{oauthSvcRedirect}
	})
	if _, err := noCodeGrant.svc.IssueEnrollmentCode(context.Background(), base); err == nil {
		t.Fatal("missing authorization_code grant must fail")
	}
	pkceFixture := newOAuthSvcFixture(t, func(params *applicationdomain.NewApplicationParams) {
		params.RequirePKCE = true
	})
	if _, err := pkceFixture.svc.IssueEnrollmentCode(context.Background(), base); err == nil {
		t.Fatal("missing PKCE must fail")
	}
	clientCredentialsFixture := newOAuthSvcFixture(t, func(params *applicationdomain.NewApplicationParams) {
		params.AllowedGrantTypes = []string{"client_credentials"}
		params.RedirectURIs = nil
	})
	if _, err := clientCredentialsFixture.svc.IssueEnrollmentCode(context.Background(), EnrollmentCodeInput{
		AppID: oauthSvcAppID, UserID: oauthSvcUserID, Scope: "openid",
	}); err == nil {
		t.Fatal("missing authorization_code grant must fail")
	}
}
