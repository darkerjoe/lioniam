// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: oauth/service Enrollment 授权码签发
// +----------------------------------------------------------------------
package service

import (
	"context"
	"net/http"
	"strings"
	"time"

	identitydomain "github.com/darkerjoe/lioniam/identity/domain"
	"github.com/darkerjoe/lioniam/oauth/domain"
	"github.com/darkerjoe/lioniam/platform/crypto"
	"github.com/darkerjoe/lioniam/platform/ids"
)

type EnrollmentCodeInput struct {
	AppID               string
	UserID              string
	RedirectURI         string
	Scope               string
	CodeChallenge       string
	CodeChallengeMethod string
	Nonce               string
	Claims              string
}

type EnrollmentCodeResult struct {
	Code        string
	RedirectURI string
	Scope       string
	ExpiresAt   time.Time
}

// IssueEnrollmentCode creates a one-time authorization code after an
// Enrollment proof has already been verified. The client still exchanges the
// code through the normal OAuth2 token endpoint with PKCE and client
// authentication, so non-browser clients do not need a custom token grant.
func (s *OAuthService) IssueEnrollmentCode(ctx context.Context, input EnrollmentCodeInput) (EnrollmentCodeResult, error) {
	app, err := s.opts.Apps.FindByID(ctx, strings.TrimSpace(input.AppID))
	if err != nil {
		return EnrollmentCodeResult{}, &OAuthError{Code: "invalid_client", Description: "unknown client", Status: http.StatusBadRequest}
	}
	if app.Status() != "active" || app.IsSystem() || app.ClientType() == "" {
		return EnrollmentCodeResult{}, &OAuthError{Code: "invalid_client", Description: "client is not active", Status: http.StatusBadRequest}
	}
	if !app.HasGrantType("authorization_code") {
		return EnrollmentCodeResult{}, &OAuthError{Code: "unauthorized_client", Description: "client is not allowed to use authorization_code", Status: http.StatusBadRequest}
	}
	if !app.HasRedirectURI(input.RedirectURI) {
		return EnrollmentCodeResult{}, &OAuthError{Code: "invalid_request", Description: "redirect_uri is not registered", Status: http.StatusBadRequest}
	}
	if err := validatePKCE(input.CodeChallenge, input.CodeChallengeMethod, app.RequirePKCE()); err != nil {
		return EnrollmentCodeResult{}, &OAuthError{Code: "invalid_request", Description: err.Error(), Status: http.StatusBadRequest}
	}
	if err := validateScope(input.Scope, app); err != nil {
		return EnrollmentCodeResult{}, &OAuthError{Code: "invalid_scope", Description: err.Error(), Status: http.StatusBadRequest}
	}
	if err := validateClaimsRequest(input.Claims, app.ClaimPolicy()); err != nil {
		return EnrollmentCodeResult{}, &OAuthError{Code: "invalid_request", Description: err.Error(), Status: http.StatusBadRequest}
	}
	user, err := s.opts.Users.FindByID(ctx, strings.TrimSpace(input.UserID))
	if err != nil || user.Status() != identitydomain.UserActive {
		return EnrollmentCodeResult{}, &OAuthError{Code: "invalid_request", Description: "user is not active", Status: http.StatusBadRequest}
	}
	now := s.opts.Clock.Now().UTC()
	raw, err := crypto.RandomToken()
	if err != nil {
		return EnrollmentCodeResult{}, &OAuthError{Code: "server_error", Description: "authorization code issuance failed", Status: http.StatusInternalServerError}
	}
	codeID, err := ids.New()
	if err != nil {
		return EnrollmentCodeResult{}, &OAuthError{Code: "server_error", Description: "authorization code issuance failed", Status: http.StatusInternalServerError}
	}
	code := domain.AuthorizationCode{
		ID: codeID, CodeHash: crypto.HashToken(raw), AppID: app.AppID(), UserID: user.ID(),
		RedirectURI: input.RedirectURI, Scope: normalizeScope(input.Scope), CodeChallenge: input.CodeChallenge,
		CodeChallengeMethod: input.CodeChallengeMethod, Nonce: input.Nonce, Claims: input.Claims,
		AuthTime: now, CreatedAt: now, ExpiresAt: now.Add(s.opts.AuthCodeTTL),
	}
	if err := s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
		return s.opts.Codes.Create(txCtx, code)
	}); err != nil {
		return EnrollmentCodeResult{}, &OAuthError{Code: "server_error", Description: "authorization code issuance failed", Status: http.StatusInternalServerError}
	}
	return EnrollmentCodeResult{Code: raw, RedirectURI: input.RedirectURI, Scope: code.Scope, ExpiresAt: code.ExpiresAt}, nil
}
