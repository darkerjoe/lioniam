// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: OAuth2/OIDC 令牌端点用例（M3）
// +----------------------------------------------------------------------
package service

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	applicationdomain "github.com/darkerjoe/lioniam/application/domain"
	identitydomain "github.com/darkerjoe/lioniam/identity/domain"
	"github.com/darkerjoe/lioniam/oauth/domain"
	"github.com/darkerjoe/lioniam/platform/crypto"
	"github.com/darkerjoe/lioniam/platform/ids"
	"github.com/golang-jwt/jwt/v5"
)

type TokenInput struct {
	GrantType        string
	Code             string
	RedirectURI      string
	CodeVerifier     string
	RefreshToken     string
	Scope            string
	ClientID         string
	ClientSecret     string
	ClientAuthMethod string
}

type TokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	RefreshToken string `json:"refresh_token,omitempty"`
	IDToken      string `json:"id_token,omitempty"`
	Scope        string `json:"scope,omitempty"`
}

func (s *OAuthService) Token(ctx context.Context, input TokenInput) (TokenResponse, error) {
	if strings.TrimSpace(input.ClientID) == "" {
		return TokenResponse{}, &OAuthError{Code: "invalid_client", Description: "client authentication failed", Status: http.StatusUnauthorized}
	}
	app, err := s.opts.Apps.AuthenticateClient(ctx, input.ClientID, input.ClientSecret, input.ClientAuthMethod)
	if err != nil {
		if errors.Is(err, applicationdomain.ErrInvalidClient) || errors.Is(err, applicationdomain.ErrDisabled) || errors.Is(err, applicationdomain.ErrNotFound) {
			return TokenResponse{}, &OAuthError{Code: "invalid_client", Description: "client authentication failed", Status: http.StatusUnauthorized}
		}
		return TokenResponse{}, &OAuthError{Code: "server_error", Description: "client authentication unavailable", Status: http.StatusInternalServerError}
	}
	switch input.GrantType {
	case "authorization_code":
		return s.grantAuthorizationCode(ctx, app, input)
	case "refresh_token":
		return s.grantRefreshToken(ctx, app, input)
	case "client_credentials":
		return s.grantClientCredentials(ctx, app, input)
	default:
		return TokenResponse{}, &OAuthError{Code: "unsupported_grant_type", Description: "grant_type is not supported", Status: http.StatusBadRequest}
	}
}

func (s *OAuthService) grantAuthorizationCode(ctx context.Context, app applicationdomain.Application, input TokenInput) (TokenResponse, error) {
	if !app.HasGrantType("authorization_code") {
		return TokenResponse{}, &OAuthError{Code: "unauthorized_client", Description: "client is not allowed to use authorization_code", Status: http.StatusBadRequest}
	}
	if strings.TrimSpace(input.Code) == "" || strings.TrimSpace(input.RedirectURI) == "" {
		return TokenResponse{}, &OAuthError{Code: "invalid_request", Description: "code and redirect_uri are required", Status: http.StatusBadRequest}
	}
	now := s.opts.Clock.Now().UTC()
	// 授权码一旦被出示就立即提交消费，即使后续 PKCE/客户端校验失败也不允许重放。
	code, err := s.opts.Codes.Consume(ctx, crypto.HashToken(input.Code), now)
	if err != nil {
		if errors.Is(err, domain.ErrCodeReused) && s.opts.RefreshTokens != nil && code.ID != "" {
			_ = s.opts.RefreshTokens.RevokeByCodeID(ctx, code.ID, "code_reuse", now)
		}
		return TokenResponse{}, invalidGrant()
	}
	if code.AppID != app.AppID || code.RedirectURI != input.RedirectURI {
		return TokenResponse{}, invalidGrant()
	}
	if code.CodeChallenge != "" {
		if strings.TrimSpace(input.CodeVerifier) == "" {
			return TokenResponse{}, &OAuthError{Code: "invalid_request", Description: "code_verifier is required", Status: http.StatusBadRequest}
		}
		if code.CodeChallengeMethod != "S256" || crypto.PKCEChallengeS256(input.CodeVerifier) != code.CodeChallenge {
			return TokenResponse{}, invalidGrant()
		}
	} else if app.RequirePKCE {
		return TokenResponse{}, invalidGrant()
	}
	user, err := s.opts.Users.FindByID(ctx, code.UserID)
	if err != nil || user.Status != identitydomain.UserActive {
		return TokenResponse{}, invalidGrant()
	}
	access, err := s.signAccessToken(ctx, app, user.ID, "user", code.Scope, code.AuthTime, code.ID, now)
	if err != nil {
		return TokenResponse{}, &OAuthError{Code: "server_error", Description: "token issuance failed", Status: http.StatusInternalServerError}
	}
	response := TokenResponse{
		AccessToken: access, TokenType: "Bearer", ExpiresIn: int(s.opts.AccessTokenTTL.Seconds()), Scope: code.Scope,
	}
	if hasScope(code.Scope, "offline_access") && app.HasGrantType("refresh_token") {
		if s.opts.RefreshTokens == nil {
			return TokenResponse{}, &OAuthError{Code: "server_error", Description: "refresh token storage unavailable", Status: http.StatusInternalServerError}
		}
		raw, record, err := s.newRefreshToken(app.AppID, user.ID, code.SessionID, code.Scope, code.ID, code.AuthTime, "", now)
		if err != nil {
			return TokenResponse{}, &OAuthError{Code: "server_error", Description: "token issuance failed", Status: http.StatusInternalServerError}
		}
		if err := s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
			return s.opts.RefreshTokens.Create(txCtx, record)
		}); err != nil {
			return TokenResponse{}, &OAuthError{Code: "server_error", Description: "token issuance failed", Status: http.StatusInternalServerError}
		}
		response.RefreshToken = raw
	}
	if hasScope(code.Scope, "openid") {
		idToken, err := s.signIDToken(ctx, app, user, code.Scope, code.Nonce, code.AuthTime, code.Claims, now)
		if err != nil {
			var oauthErr *OAuthError
			if errors.As(err, &oauthErr) {
				return TokenResponse{}, oauthErr
			}
			return TokenResponse{}, &OAuthError{Code: "server_error", Description: "token issuance failed", Status: http.StatusInternalServerError}
		}
		response.IDToken = idToken
	}
	return response, nil
}

func (s *OAuthService) grantRefreshToken(ctx context.Context, app applicationdomain.Application, input TokenInput) (TokenResponse, error) {
	if !app.HasGrantType("refresh_token") {
		return TokenResponse{}, &OAuthError{Code: "unauthorized_client", Description: "client is not allowed to use refresh_token", Status: http.StatusBadRequest}
	}
	if s.opts.RefreshTokens == nil {
		return TokenResponse{}, &OAuthError{Code: "server_error", Description: "refresh token storage unavailable", Status: http.StatusInternalServerError}
	}
	if strings.TrimSpace(input.RefreshToken) == "" {
		return TokenResponse{}, &OAuthError{Code: "invalid_request", Description: "refresh_token is required", Status: http.StatusBadRequest}
	}
	now := s.opts.Clock.Now().UTC()
	var response TokenResponse
	var reuse bool
	err := s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
		token, err := s.opts.RefreshTokens.FindByHash(txCtx, crypto.HashToken(input.RefreshToken))
		if err != nil {
			return invalidGrant()
		}
		if token.AppID != app.AppID || token.RevokedAt != nil {
			return invalidGrant()
		}
		if token.RotatedAt != nil {
			if err := s.opts.RefreshTokens.RevokeFamily(txCtx, token.FamilyID, "reuse_detected", now); err != nil {
				return err
			}
			reuse = true
			return nil
		}
		if !token.ExpiresAt.After(now) {
			return invalidGrant()
		}
		user, err := s.opts.Users.FindByID(txCtx, token.UserID)
		if err != nil || user.Status != identitydomain.UserActive {
			return invalidGrant()
		}
		access, err := s.signAccessToken(txCtx, app, user.ID, "user", token.Scope, token.AuthTime, token.CodeID, now)
		if err != nil {
			return err
		}
		raw, record, err := s.newRefreshToken(app.AppID, user.ID, token.SessionID, token.Scope, token.CodeID, token.AuthTime, token.FamilyID, now)
		if err != nil {
			return err
		}
		if err := s.opts.RefreshTokens.Create(txCtx, record); err != nil {
			return err
		}
		if err := s.opts.RefreshTokens.Rotate(txCtx, token.ID, record.ID, now); err != nil {
			return mapRefreshRotateError(err)
		}
		response = TokenResponse{
			AccessToken: access, TokenType: "Bearer", ExpiresIn: int(s.opts.AccessTokenTTL.Seconds()),
			RefreshToken: raw, Scope: token.Scope,
		}
		if hasScope(token.Scope, "openid") {
			claimsRequest := ""
			if token.CodeID != "" {
				claimsRequest, err = s.opts.Codes.Claims(txCtx, token.CodeID)
				if err != nil {
					return err
				}
			}
			idToken, err := s.signIDToken(txCtx, app, user, token.Scope, "", token.AuthTime, claimsRequest, now)
			if err != nil {
				return err
			}
			response.IDToken = idToken
		}
		return nil
	})
	if err != nil {
		if oauthErr, ok := err.(*OAuthError); ok {
			return TokenResponse{}, oauthErr
		}
		return TokenResponse{}, &OAuthError{Code: "server_error", Description: "refresh failed", Status: http.StatusInternalServerError}
	}
	if reuse {
		return TokenResponse{}, invalidGrant()
	}
	return response, nil
}

func (s *OAuthService) grantClientCredentials(ctx context.Context, app applicationdomain.Application, input TokenInput) (TokenResponse, error) {
	if app.ClientType != applicationdomain.ClientConfidential || !app.HasGrantType("client_credentials") {
		return TokenResponse{}, &OAuthError{Code: "unauthorized_client", Description: "client is not allowed to use client_credentials", Status: http.StatusBadRequest}
	}
	scope := normalizeScope(input.Scope)
	if scope == "" {
		return TokenResponse{}, &OAuthError{Code: "invalid_scope", Description: "scope is required", Status: http.StatusBadRequest}
	}
	for _, item := range strings.Fields(scope) {
		if !app.HasScope(item) || item == "offline_access" {
			return TokenResponse{}, &OAuthError{Code: "invalid_scope", Description: "scope is not allowed", Status: http.StatusBadRequest}
		}
	}
	now := s.opts.Clock.Now().UTC()
	access, err := s.signAccessToken(ctx, app, app.AppID, "service", scope, time.Time{}, "", now)
	if err != nil {
		return TokenResponse{}, &OAuthError{Code: "server_error", Description: "token issuance failed", Status: http.StatusInternalServerError}
	}
	return TokenResponse{
		AccessToken: access, TokenType: "Bearer", ExpiresIn: int(s.opts.AccessTokenTTL.Seconds()), Scope: scope,
	}, nil
}

func (s *OAuthService) signAccessToken(ctx context.Context, app applicationdomain.Application, subjectID, subjectType, scope string, authTime time.Time, codeID string, now time.Time) (string, error) {
	jti, err := ids.New()
	if err != nil {
		return "", err
	}
	claims := jwt.MapClaims{
		"iss": s.opts.Issuer, "sub": subjectID, "subject_type": subjectType, "aud": s.opts.Audience,
		"exp": now.Add(s.opts.AccessTokenTTL).Unix(), "iat": now.Unix(), "jti": jti,
		"client_id": app.AppID, "azp": app.AppID, "scope": scope,
	}
	if subjectType == "user" {
		claims["auth_time"] = authTime.Unix()
		claims["amr"] = []string{"password"}
	}
	if codeID != "" {
		claims["code_id"] = codeID
	}
	return s.opts.Signer.Sign(ctx, claims)
}

func (s *OAuthService) signIDToken(ctx context.Context, app applicationdomain.Application, user identitydomain.User, scope, nonce string, authTime time.Time, claimsRequestRaw string, now time.Time) (string, error) {
	claims := jwt.MapClaims{
		"iss": s.opts.Issuer, "sub": user.ID, "aud": app.AppID,
		"exp": now.Add(s.opts.AccessTokenTTL).Unix(), "iat": now.Unix(), "auth_time": authTime.Unix(),
		"acr": SupportedACR,
	}
	if nonce != "" {
		claims["nonce"] = nonce
	}
	claimRequest, err := parseClaimsRequest(claimsRequestRaw)
	if err != nil {
		return "", &OAuthError{Code: "invalid_request", Description: "invalid claims request", Status: http.StatusBadRequest}
	}
	policy := app.ParsedClaimPolicy()
	nameRequirement, nameRequested := claimRequest.IDToken[applicationdomain.ClaimPolicyName]
	if policy.AllowsIDToken(applicationdomain.ClaimPolicyName) && (hasScope(scope, "profile") || nameRequested) {
		if user.DisplayName != "" {
			claims["name"] = user.DisplayName
		} else if nameRequested && nameRequirement.Essential {
			return "", &OAuthError{Code: "invalid_request", Description: "essential id_token claim name is unavailable", Status: http.StatusBadRequest}
		}
	}
	emailRequirement, emailRequested := claimRequest.IDToken[applicationdomain.ClaimPolicyEmail]
	if policy.AllowsIDToken(applicationdomain.ClaimPolicyEmail) && (hasScope(scope, "email") || emailRequested) {
		if user.EmailVerifiedAt != nil && user.Email != "" {
			claims["email"] = user.Email
			claims["email_verified"] = true
		} else if emailRequested && emailRequirement.Essential {
			return "", &OAuthError{Code: "invalid_request", Description: "essential id_token claim email is unavailable", Status: http.StatusBadRequest}
		}
	}
	return s.opts.Signer.Sign(ctx, claims)
}

func (s *OAuthService) newRefreshToken(appID, userID, sessionID, scope, codeID string, authTime time.Time, familyID string, now time.Time) (string, domain.RefreshToken, error) {
	raw, err := crypto.RandomToken()
	if err != nil {
		return "", domain.RefreshToken{}, err
	}
	id, err := ids.New()
	if err != nil {
		return "", domain.RefreshToken{}, err
	}
	if familyID == "" {
		familyID, err = ids.New()
		if err != nil {
			return "", domain.RefreshToken{}, err
		}
	}
	return raw, domain.RefreshToken{
		ID: id, TokenHash: crypto.HashToken(raw), FamilyID: familyID, AppID: appID, UserID: userID,
		SessionID: sessionID, Scope: scope, CodeID: codeID, AuthTime: authTime, CreatedAt: now, ExpiresAt: now.Add(s.opts.RefreshTokenTTL),
	}, nil
}

func mapRefreshRotateError(err error) error {
	if errors.Is(err, domain.ErrRefreshTokenNotFound) {
		// 并发刷新时另一个请求已先完成轮换；当前事务回滚并返回
		// invalid_grant，而不是把竞态暴露为 500。
		return invalidGrant()
	}
	return err
}

func hasScope(scope, wanted string) bool {
	for _, item := range strings.Fields(scope) {
		if item == wanted {
			return true
		}
	}
	return false
}

func invalidGrant() *OAuthError {
	return &OAuthError{Code: "invalid_grant", Description: "invalid or expired grant", Status: http.StatusBadRequest}
}
