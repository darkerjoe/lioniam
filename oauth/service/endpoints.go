// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: OAuth introspection / revocation / userinfo / logout 用例（M3）
// +----------------------------------------------------------------------
package service

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	applicationdomain "github.com/darkerjoe/lioniam/application/domain"
	identitydomain "github.com/darkerjoe/lioniam/identity/domain"
	"github.com/darkerjoe/lioniam/platform/crypto"
	"github.com/golang-jwt/jwt/v5"
)

type IntrospectInput struct {
	Token            string
	TokenTypeHint    string
	ClientID         string
	ClientSecret     string
	ClientAuthMethod string
}

type RevokeInput struct {
	Token            string
	TokenTypeHint    string
	ClientID         string
	ClientSecret     string
	ClientAuthMethod string
}

type LogoutInput struct {
	ClientID              string
	PostLogoutRedirectURI string
	State                 string
	SessionToken          string
}

func (s *OAuthService) Introspect(ctx context.Context, input IntrospectInput) (map[string]any, error) {
	app, err := s.authenticateClient(ctx, input.ClientID, input.ClientSecret, input.ClientAuthMethod)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(input.Token) == "" {
		return nil, &OAuthError{Code: "invalid_request", Description: "token is required", Status: http.StatusBadRequest}
	}
	now := s.opts.Clock.Now().UTC()
	if input.TokenTypeHint != "refresh_token" {
		if claims, err := s.parseAccessToken(ctx, input.Token); err == nil {
			if claimString(claims, "client_id") != app.AppID {
				return map[string]any{"active": false}, nil
			}
			subjectType := claimString(claims, "subject_type")
			switch subjectType {
			case "user":
				user, err := s.opts.Users.FindByID(ctx, claimString(claims, "sub"))
				if err != nil || user.Status != identitydomain.UserActive {
					return map[string]any{"active": false}, nil
				}
			case "service":
				if claimString(claims, "sub") != app.AppID {
					return map[string]any{"active": false}, nil
				}
			default:
				return map[string]any{"active": false}, nil
			}
			response := map[string]any{
				"active": true, "scope": claimString(claims, "scope"), "client_id": app.AppID,
				"sub": claimString(claims, "sub"), "subject_type": subjectType,
				"aud": claims["aud"], "iss": claimString(claims, "iss"),
				"exp": claimInt64(claims, "exp"), "iat": claimInt64(claims, "iat"),
				"jti": claimString(claims, "jti"), "token_type": "Bearer",
			}
			return response, nil
		}
	}
	if s.opts.RefreshTokens != nil {
		token, err := s.opts.RefreshTokens.FindByHash(ctx, crypto.HashToken(input.Token))
		if err == nil {
			if token.AppID != app.AppID || token.RevokedAt != nil || token.RotatedAt != nil || !token.ExpiresAt.After(now) {
				return map[string]any{"active": false}, nil
			}
			user, err := s.opts.Users.FindByID(ctx, token.UserID)
			if err != nil || user.Status != identitydomain.UserActive {
				return map[string]any{"active": false}, nil
			}
			return map[string]any{
				"active": true, "scope": token.Scope, "client_id": app.AppID, "sub": token.UserID,
				"subject_type": "user", "aud": s.opts.Audience, "iss": s.opts.Issuer,
				"exp": token.ExpiresAt.Unix(), "iat": token.CreatedAt.Unix(),
				"jti": token.ID, "token_type": "refresh_token",
			}, nil
		}
	}
	return map[string]any{"active": false}, nil
}

func (s *OAuthService) Revoke(ctx context.Context, input RevokeInput) error {
	app, err := s.authenticateClient(ctx, input.ClientID, input.ClientSecret, input.ClientAuthMethod)
	if err != nil {
		return err
	}
	if strings.TrimSpace(input.Token) == "" {
		return &OAuthError{Code: "invalid_request", Description: "token is required", Status: http.StatusBadRequest}
	}
	if claims, err := s.parseAccessToken(ctx, input.Token); err == nil {
		_ = claims
		// Access tokens are short-lived JWTs; v1 does not maintain a JWT denylist.
		return nil
	}
	if s.opts.RefreshTokens == nil {
		return nil
	}
	token, err := s.opts.RefreshTokens.FindByHash(ctx, crypto.HashToken(input.Token))
	if err != nil || token.AppID != app.AppID {
		return nil
	}
	now := s.opts.Clock.Now().UTC()
	return s.opts.RefreshTokens.RevokeFamily(ctx, token.FamilyID, "revoked", now)
}

func (s *OAuthService) UserInfo(ctx context.Context, rawToken string) (map[string]any, error) {
	if strings.TrimSpace(rawToken) == "" {
		return nil, &OAuthError{Code: "invalid_token", Description: "access token is required", Status: http.StatusUnauthorized}
	}
	claims, err := s.parseAccessToken(ctx, rawToken)
	if err != nil {
		return nil, &OAuthError{Code: "invalid_token", Description: "access token is invalid or expired", Status: http.StatusUnauthorized}
	}
	if claimString(claims, "subject_type") != "user" {
		return nil, &OAuthError{Code: "invalid_token", Description: "user access token is required", Status: http.StatusUnauthorized}
	}
	if !hasScope(claimString(claims, "scope"), "openid") {
		return nil, &OAuthError{Code: "insufficient_scope", Description: "openid scope is required", Status: http.StatusForbidden}
	}
	user, err := s.opts.Users.FindByID(ctx, claimString(claims, "sub"))
	if err != nil || user.Status != identitydomain.UserActive {
		return nil, &OAuthError{Code: "invalid_token", Description: "subject is not active", Status: http.StatusUnauthorized}
	}
	scope := claimString(claims, "scope")
	app, err := s.opts.Apps.FindByID(ctx, claimString(claims, "client_id"))
	if err != nil || app.Status != applicationdomain.StatusActive {
		return nil, &OAuthError{Code: "invalid_token", Description: "access token client is not active", Status: http.StatusUnauthorized}
	}
	claimsRequestRaw := ""
	if codeID := claimString(claims, "code_id"); codeID != "" {
		claimsRequestRaw, err = s.opts.Codes.Claims(ctx, codeID)
		if err != nil {
			return nil, &OAuthError{Code: "invalid_token", Description: "access token claims request is unavailable", Status: http.StatusUnauthorized}
		}
	}
	claimRequest, err := parseClaimsRequest(claimsRequestRaw)
	if err != nil {
		return nil, &OAuthError{Code: "invalid_token", Description: "access token claims request is invalid", Status: http.StatusUnauthorized}
	}
	policy := app.ParsedClaimPolicy()
	result := map[string]any{"sub": user.ID}
	nameRequirement, nameRequested := claimRequest.UserInfo[applicationdomain.ClaimPolicyName]
	if policy.AllowsUserInfo(applicationdomain.ClaimPolicyName) && (hasScope(scope, "profile") || nameRequested) {
		if user.DisplayName != "" {
			result["name"] = user.DisplayName
		} else if nameRequested && nameRequirement.Essential {
			return nil, &OAuthError{Code: "invalid_request", Description: "essential userinfo claim name is unavailable", Status: http.StatusBadRequest}
		}
	}
	emailRequirement, emailRequested := claimRequest.UserInfo[applicationdomain.ClaimPolicyEmail]
	if policy.AllowsUserInfo(applicationdomain.ClaimPolicyEmail) && (hasScope(scope, "email") || emailRequested) {
		if user.EmailVerifiedAt != nil && user.Email != "" {
			result["email"] = user.Email
			result["email_verified"] = true
		} else if emailRequested && emailRequirement.Essential {
			return nil, &OAuthError{Code: "invalid_request", Description: "essential userinfo claim email is unavailable", Status: http.StatusBadRequest}
		}
	}
	return result, nil
}

// Logout 销毁当前会话与关联刷新令牌；返回重定向 URL（无 post_logout_redirect_uri 时为空）。
func (s *OAuthService) Logout(ctx context.Context, input LogoutInput) (string, error) {
	if strings.TrimSpace(input.ClientID) == "" {
		return "", &OAuthError{Code: "invalid_request", Description: "client_id is required", Status: http.StatusBadRequest}
	}
	app, err := s.opts.Apps.FindByID(ctx, input.ClientID)
	if err != nil || app.Status != applicationdomain.StatusActive {
		return "", &OAuthError{Code: "invalid_request", Description: "unknown client", Status: http.StatusBadRequest}
	}
	if input.PostLogoutRedirectURI != "" && !app.HasPostLogoutRedirectURI(input.PostLogoutRedirectURI) {
		return "", &OAuthError{Code: "invalid_request", Description: "post_logout_redirect_uri is not registered", Status: http.StatusBadRequest}
	}
	now := s.opts.Clock.Now().UTC()
	if strings.TrimSpace(input.SessionToken) != "" {
		if current, err := s.opts.Sessions.CurrentSession(ctx, input.SessionToken); err == nil {
			if s.opts.RefreshTokens != nil {
				if err := s.opts.RefreshTokens.RevokeBySessionID(ctx, current.Session.ID, "logout", now); err != nil {
					return "", &OAuthError{Code: "server_error", Description: "logout failed", Status: http.StatusInternalServerError}
				}
			}
		}
		if err := s.opts.Sessions.Logout(ctx, input.SessionToken); err != nil {
			return "", &OAuthError{Code: "server_error", Description: "logout failed", Status: http.StatusInternalServerError}
		}
	}
	if input.PostLogoutRedirectURI == "" {
		return "", nil
	}
	redirect, err := buildRedirect(input.PostLogoutRedirectURI, map[string]string{"state": input.State})
	if err != nil {
		return "", &OAuthError{Code: "invalid_request", Description: "invalid post_logout_redirect_uri", Status: http.StatusBadRequest}
	}
	return redirect, nil
}

func (s *OAuthService) authenticateClient(ctx context.Context, clientID, clientSecret, method string) (applicationdomain.Application, error) {
	if strings.TrimSpace(clientID) == "" {
		return applicationdomain.Application{}, &OAuthError{Code: "invalid_client", Description: "client authentication failed", Status: http.StatusUnauthorized}
	}
	app, err := s.opts.Apps.AuthenticateClient(ctx, clientID, clientSecret, method)
	if err != nil {
		return applicationdomain.Application{}, &OAuthError{Code: "invalid_client", Description: "client authentication failed", Status: http.StatusUnauthorized}
	}
	return app, nil
}

type AccessToken struct {
	SubjectID   string
	SubjectType string
	ClientID    string
	Scope       string
	Claims      jwt.MapClaims
}

func (s *OAuthService) VerifyAccessToken(ctx context.Context, raw string) (AccessToken, error) {
	claims, err := s.parseAccessToken(ctx, raw)
	if err != nil {
		return AccessToken{}, &OAuthError{Code: "invalid_token", Description: "access token is invalid or expired", Status: http.StatusUnauthorized}
	}
	token := AccessToken{
		SubjectID: claimString(claims, "sub"), SubjectType: claimString(claims, "subject_type"),
		ClientID: claimString(claims, "client_id"), Scope: claimString(claims, "scope"), Claims: claims,
	}
	if token.SubjectID == "" || token.SubjectType == "" || token.ClientID == "" {
		return AccessToken{}, &OAuthError{Code: "invalid_token", Description: "access token has invalid claims", Status: http.StatusUnauthorized}
	}
	return token, nil
}

func (s *OAuthService) parseAccessToken(ctx context.Context, raw string) (jwt.MapClaims, error) {
	token, err := jwt.Parse(raw, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		if kid == "" {
			return nil, fmt.Errorf("access token has no key id")
		}
		key, err := s.opts.Keys.Find(ctx, kid)
		if err != nil {
			return nil, err
		}
		if t.Method.Alg() != key.Algorithm {
			return nil, fmt.Errorf("unexpected signing algorithm")
		}
		return key.Public, nil
	}, jwt.WithValidMethods([]string{"RS256", "ES256"}), jwt.WithIssuer(s.opts.Issuer),
		jwt.WithAudience(s.opts.Audience), jwt.WithExpirationRequired())
	if err != nil || !token.Valid {
		return nil, fmt.Errorf("access token is invalid")
	}
	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		return nil, fmt.Errorf("access token has invalid claims")
	}
	clientID := claimString(claims, "client_id")
	if clientID == "" {
		return nil, fmt.Errorf("access token has no client")
	}
	app, err := s.opts.Apps.FindByID(ctx, clientID)
	if err != nil || app.Status != applicationdomain.StatusActive {
		return nil, fmt.Errorf("access token client is not active")
	}
	if claimString(claims, "subject_type") == "user" {
		user, err := s.opts.Users.FindByID(ctx, claimString(claims, "sub"))
		if err != nil || user.Status != identitydomain.UserActive {
			return nil, fmt.Errorf("access token subject is not active")
		}
	}
	if codeID := claimString(claims, "code_id"); codeID != "" {
		reused, err := s.opts.Codes.IsReused(ctx, codeID)
		if err != nil {
			return nil, fmt.Errorf("access token revocation check failed")
		}
		if reused {
			return nil, fmt.Errorf("access token has been revoked")
		}
	}
	return claims, nil
}

func claimString(claims jwt.MapClaims, key string) string {
	if value, ok := claims[key].(string); ok {
		return value
	}
	return ""
}

func claimInt64(claims jwt.MapClaims, key string) int64 {
	switch value := claims[key].(type) {
	case float64:
		return int64(value)
	case int64:
		return value
	default:
		return 0
	}
}
