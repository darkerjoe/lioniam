// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: OAuth2/OIDC 授权请求与令牌用例（M3）
// +----------------------------------------------------------------------
package service

import (
	"context"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	applicationdomain "github.com/darkerjoe/lioniam/application/domain"
	identitydomain "github.com/darkerjoe/lioniam/identity/domain"
	identityservice "github.com/darkerjoe/lioniam/identity/service"
	"github.com/darkerjoe/lioniam/oauth/domain"
	"github.com/darkerjoe/lioniam/platform/clock"
	"github.com/darkerjoe/lioniam/platform/crypto"
	"github.com/darkerjoe/lioniam/platform/ids"
	"github.com/google/uuid"
)

// OAuthError 是协议错误；RedirectURL 非空时由 HTTP 层返回 302，否则返回标准 JSON 错误。
type OAuthError struct {
	Code        string
	Description string
	Status      int
	RedirectURL string
}

func (e *OAuthError) Error() string {
	return e.Code + ": " + e.Description
}

type ApplicationResolver interface {
	FindByID(ctx context.Context, appID string) (applicationdomain.Application, error)
	AuthenticateClient(ctx context.Context, clientID, clientSecret, method string) (applicationdomain.Application, error)
}

// SupportedACR is the authentication context class fulfilled by the current
// password-based login flow.
const SupportedACR = "urn:lioniam:acr:password"

type SessionReader interface {
	CurrentSession(ctx context.Context, sessionToken string) (identityservice.SessionUser, error)
	Logout(ctx context.Context, sessionToken string) error
}

type UserReader interface {
	FindByID(ctx context.Context, id string) (identitydomain.User, error)
}

type TxManager interface {
	WithTx(ctx context.Context, fn func(context.Context) error) error
}

type Options struct {
	Apps                ApplicationResolver
	Sessions            SessionReader
	Users               UserReader
	AuthorizeRequests   domain.AuthorizeRequestRepository
	Codes               domain.AuthorizationCodeRepository
	RefreshTokens       domain.RefreshTokenRepository
	Tx                  TxManager
	Clock               clock.Clock
	Signer              *crypto.JWTSigner
	Keys                crypto.KeyProvider
	Issuer              string
	Audience            string
	AuthUIBaseURL       string
	AuthCodeTTL         time.Duration
	AccessTokenTTL      time.Duration
	RefreshTokenTTL     time.Duration
	AuthorizeRequestTTL time.Duration
}

type OAuthService struct {
	opts Options
}

func NewOAuthService(opts Options) (*OAuthService, error) {
	if opts.Apps == nil || opts.Sessions == nil || opts.Users == nil || opts.AuthorizeRequests == nil || opts.Codes == nil {
		return nil, fmt.Errorf("oauth service: dependencies are required")
	}
	if opts.Tx == nil || opts.Signer == nil || opts.Keys == nil {
		return nil, fmt.Errorf("oauth service: transaction, signer and keys are required")
	}
	if opts.Clock == nil {
		opts.Clock = clock.System{}
	}
	if opts.AuthCodeTTL <= 0 {
		opts.AuthCodeTTL = 60 * time.Second
	}
	if opts.AccessTokenTTL <= 0 {
		opts.AccessTokenTTL = 10 * time.Minute
	}
	if opts.RefreshTokenTTL <= 0 {
		opts.RefreshTokenTTL = 14 * 24 * time.Hour
	}
	if opts.AuthorizeRequestTTL <= 0 {
		opts.AuthorizeRequestTTL = 10 * time.Minute
	}
	if strings.TrimSpace(opts.AuthUIBaseURL) == "" || strings.TrimSpace(opts.Issuer) == "" {
		return nil, fmt.Errorf("oauth service: issuer and auth UI base URL are required")
	}
	return &OAuthService{opts: opts}, nil
}

type AuthorizeInput struct {
	RequestID           string
	ClientID            string
	RedirectURI         string
	ResponseType        string
	Scope               string
	State               string
	Nonce               string
	Claims              string
	Request             string
	RequestURI          string
	CodeChallenge       string
	CodeChallengeMethod string
	Prompt              string
	MaxAge              string
}

type AuthorizeResult struct {
	RedirectURL string
}

type codeIssueResult struct {
	redirectURL string
}

// Authorize 处理初始 /oauth2/authorize 或登录后携带 request_id 的恢复请求。
func (s *OAuthService) Authorize(ctx context.Context, input AuthorizeInput, sessionToken string) (AuthorizeResult, error) {
	now := s.opts.Clock.Now().UTC()
	if strings.TrimSpace(input.RequestID) != "" {
		return s.resumeAuthorization(ctx, input.RequestID, sessionToken, now)
	}
	return s.startAuthorization(ctx, input, sessionToken, now)
}

func (s *OAuthService) startAuthorization(ctx context.Context, input AuthorizeInput, sessionToken string, now time.Time) (AuthorizeResult, error) {
	app, err := s.opts.Apps.FindByID(ctx, input.ClientID)
	if err != nil {
		return AuthorizeResult{}, &OAuthError{Code: "invalid_client", Description: "unknown client", Status: 400}
	}
	if app.Status() != applicationdomain.StatusActive || app.IsSystem() || app.ClientType() == "" {
		return AuthorizeResult{}, &OAuthError{Code: "invalid_client", Description: "client is not active", Status: 400}
	}
	if !app.HasRedirectURI(input.RedirectURI) {
		return AuthorizeResult{}, &OAuthError{Code: "invalid_request", Description: "redirect_uri is not registered", Status: 400}
	}
	if strings.TrimSpace(input.Request) != "" {
		return AuthorizeResult{}, redirectError(input.RedirectURI, input.State, "request_not_supported", "request objects are not supported")
	}
	if strings.TrimSpace(input.RequestURI) != "" {
		return AuthorizeResult{}, redirectError(input.RedirectURI, input.State, "request_uri_not_supported", "request_uri is not supported")
	}
	if input.ResponseType != "code" {
		return AuthorizeResult{}, redirectError(input.RedirectURI, input.State, "unsupported_response_type", "response_type must be code")
	}
	if err := validatePKCE(input.CodeChallenge, input.CodeChallengeMethod, app.RequirePKCE()); err != nil {
		return AuthorizeResult{}, redirectError(input.RedirectURI, input.State, "invalid_request", err.Error())
	}
	if err := validateScope(input.Scope, app); err != nil {
		return AuthorizeResult{}, redirectError(input.RedirectURI, input.State, "invalid_scope", err.Error())
	}
	claimsRequest := strings.TrimSpace(input.Claims)
	if err := validateClaimsRequest(claimsRequest, app.ClaimPolicy()); err != nil {
		return AuthorizeResult{}, redirectError(input.RedirectURI, input.State, "invalid_request", err.Error())
	}
	forceLogin, promptNone, err := parsePrompt(input.Prompt)
	if err != nil {
		return AuthorizeResult{}, redirectError(input.RedirectURI, input.State, "invalid_request", err.Error())
	}
	maxAge, err := parseMaxAge(input.MaxAge)
	if err != nil {
		return AuthorizeResult{}, redirectError(input.RedirectURI, input.State, "invalid_request", err.Error())
	}
	requestID, err := ids.New()
	if err != nil {
		return AuthorizeResult{}, &OAuthError{Code: "server_error", Description: "cannot create authorization request", Status: 500}
	}
	request := domain.AuthorizeRequest{
		ID: requestID, AppID: app.AppID(), RedirectURI: input.RedirectURI, Scope: normalizeScope(input.Scope),
		State: input.State, Nonce: input.Nonce, Claims: claimsRequest, CodeChallenge: input.CodeChallenge,
		CodeChallengeMethod: input.CodeChallengeMethod, Status: domain.AuthorizePendingLogin,
		CreatedAt: now, ExpiresAt: now.Add(s.opts.AuthorizeRequestTTL),
	}
	session, sessionOK := s.currentSession(ctx, sessionToken)
	if sessionOK && forceLogin {
		sessionOK = false
	}
	if sessionOK && maxAge != nil && now.Sub(session.Session.AuthenticatedAt) > *maxAge {
		sessionOK = false
	}
	if promptNone && !sessionOK {
		return AuthorizeResult{}, redirectError(input.RedirectURI, input.State, "login_required", "user authentication is required")
	}
	if sessionOK {
		request.UserID = session.User.ID()
		request.SessionID = session.Session.ID
		request.Status = domain.AuthorizePendingAuthorization
	}
	var result codeIssueResult
	if err := s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
		if err := s.opts.AuthorizeRequests.Create(txCtx, request); err != nil {
			return err
		}
		if sessionOK {
			issued, err := s.issueCode(txCtx, request, session.User, session.Session.AuthenticatedAt, now)
			if err != nil {
				return err
			}
			result = issued
		}
		return nil
	}); err != nil {
		return AuthorizeResult{}, &OAuthError{Code: "server_error", Description: "cannot persist authorization request", Status: 500}
	}
	if !sessionOK {
		return AuthorizeResult{RedirectURL: s.loginRedirect(request.ID)}, nil
	}
	return AuthorizeResult{RedirectURL: result.redirectURL}, nil
}

func (s *OAuthService) resumeAuthorization(ctx context.Context, requestID, sessionToken string, now time.Time) (AuthorizeResult, error) {
	if _, err := uuid.Parse(requestID); err != nil {
		return AuthorizeResult{}, &OAuthError{Code: "invalid_request", Description: "authorization request not found", Status: 400}
	}
	request, err := s.opts.AuthorizeRequests.FindByID(ctx, requestID)
	if err != nil {
		return AuthorizeResult{}, &OAuthError{Code: "invalid_request", Description: "authorization request not found", Status: 400}
	}
	if request.Status == domain.AuthorizeCompleted || request.Status == domain.AuthorizeFailed || request.Status == domain.AuthorizeExpired {
		return AuthorizeResult{}, redirectError(request.RedirectURI, request.State, "invalid_request", "authorization request is no longer valid")
	}
	if !request.ExpiresAt.After(now) {
		request.Status = domain.AuthorizeExpired
		_ = s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
			return s.opts.AuthorizeRequests.Update(txCtx, request)
		})
		return AuthorizeResult{}, redirectError(request.RedirectURI, request.State, "invalid_request", "authorization request expired")
	}
	app, err := s.opts.Apps.FindByID(ctx, request.AppID)
	if err != nil || app.Status() != applicationdomain.StatusActive {
		return AuthorizeResult{}, redirectError(request.RedirectURI, request.State, "invalid_client", "client is not active")
	}
	session, sessionOK := s.currentSession(ctx, sessionToken)
	if !sessionOK {
		request.Status = domain.AuthorizePendingLogin
		_ = s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
			return s.opts.AuthorizeRequests.Update(txCtx, request)
		})
		return AuthorizeResult{RedirectURL: s.loginRedirect(request.ID)}, nil
	}
	if request.UserID != "" && request.UserID != session.User.ID() {
		return AuthorizeResult{}, redirectError(request.RedirectURI, request.State, "invalid_request", "session user does not match authorization request")
	}
	if err := validateScope(request.Scope, app); err != nil {
		return AuthorizeResult{}, redirectError(request.RedirectURI, request.State, "invalid_scope", err.Error())
	}
	request.UserID = session.User.ID()
	request.SessionID = session.Session.ID
	request.Status = domain.AuthorizePendingAuthorization
	var issued codeIssueResult
	if err := s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
		if err := s.opts.AuthorizeRequests.Update(txCtx, request); err != nil {
			return err
		}
		result, err := s.issueCode(txCtx, request, session.User, session.Session.AuthenticatedAt, now)
		if err != nil {
			return err
		}
		issued = result
		return nil
	}); err != nil {
		return AuthorizeResult{}, &OAuthError{Code: "server_error", Description: "cannot issue authorization code", Status: 500}
	}
	return AuthorizeResult{RedirectURL: issued.redirectURL}, nil
}

func (s *OAuthService) issueCode(ctx context.Context, request domain.AuthorizeRequest, user identitydomain.User, authTime, now time.Time) (codeIssueResult, error) {
	rawCode, err := crypto.RandomToken()
	if err != nil {
		return codeIssueResult{}, err
	}
	codeID, err := ids.New()
	if err != nil {
		return codeIssueResult{}, err
	}
	code := domain.AuthorizationCode{
		ID: codeID, CodeHash: crypto.HashToken(rawCode), AppID: request.AppID, UserID: user.ID(),
		SessionID: request.SessionID, RedirectURI: request.RedirectURI, Scope: request.Scope,
		CodeChallenge: request.CodeChallenge, CodeChallengeMethod: request.CodeChallengeMethod,
		Nonce: request.Nonce, Claims: request.Claims, AuthTime: authTime, CreatedAt: now, ExpiresAt: now.Add(s.opts.AuthCodeTTL),
	}
	if err := s.opts.Codes.Create(ctx, code); err != nil {
		return codeIssueResult{}, err
	}
	request.Status = domain.AuthorizeCompleted
	request.CompletedAt = &now
	if err := s.opts.AuthorizeRequests.Update(ctx, request); err != nil {
		return codeIssueResult{}, err
	}
	redirect, err := buildRedirect(request.RedirectURI, map[string]string{"code": rawCode, "state": request.State})
	if err != nil {
		return codeIssueResult{}, err
	}
	return codeIssueResult{redirectURL: redirect}, nil
}

func (s *OAuthService) currentSession(ctx context.Context, token string) (identityservice.SessionUser, bool) {
	if strings.TrimSpace(token) == "" {
		return identityservice.SessionUser{}, false
	}
	session, err := s.opts.Sessions.CurrentSession(ctx, token)
	if err != nil {
		return identityservice.SessionUser{}, false
	}
	return session, true
}

func (s *OAuthService) loginRedirect(requestID string) string {
	return strings.TrimRight(s.opts.AuthUIBaseURL, "/") + "/login?request_id=" + url.QueryEscape(requestID)
}

func parsePrompt(value string) (forceLogin bool, promptNone bool, err error) {
	fields := strings.Fields(value)
	if len(fields) == 0 {
		return false, false, nil
	}
	seen := map[string]bool{}
	hasOther := false
	for _, item := range fields {
		if seen[item] {
			continue
		}
		seen[item] = true
		switch item {
		case "none":
			promptNone = true
		case "login":
			forceLogin = true
			hasOther = true
		default:
			// Unknown prompt values are ignored per OIDC Core. We do not
			// have a consent/account-selection UI yet, so those values are
			// treated as a normal authorization interaction.
			hasOther = true
		}
	}
	if promptNone && hasOther {
		return false, false, fmt.Errorf("prompt=none cannot be combined with other values")
	}
	return forceLogin, promptNone, nil
}

func parseMaxAge(value string) (*time.Duration, error) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return nil, nil
	}
	seconds, err := strconv.ParseInt(trimmed, 10, 64)
	if err != nil || seconds < 0 {
		return nil, fmt.Errorf("max_age must be a non-negative integer")
	}
	if seconds > 1<<62 {
		seconds = 1 << 62
	}
	duration := time.Duration(seconds) * time.Second
	return &duration, nil
}

func validatePKCE(challenge, method string, required bool) error {
	challenge = strings.TrimSpace(challenge)
	method = strings.TrimSpace(method)
	if challenge == "" && method == "" {
		if required {
			return fmt.Errorf("code_challenge is required")
		}
		return nil
	}
	if challenge == "" {
		return fmt.Errorf("code_challenge is required when code_challenge_method is set")
	}
	if method != "S256" {
		return fmt.Errorf("code_challenge_method must be S256")
	}
	return nil
}

func validateScope(scope string, app applicationdomain.Application) error {
	normalized := normalizeScope(scope)
	if normalized == "" {
		return fmt.Errorf("scope is required")
	}
	for _, item := range strings.Fields(normalized) {
		if !app.HasScope(item) {
			return fmt.Errorf("scope %q is not allowed for this client", item)
		}
		if item == "offline_access" && !app.HasGrantType("refresh_token") {
			return fmt.Errorf("offline_access requires refresh_token grant")
		}
	}
	return nil
}

func normalizeScope(scope string) string {
	return strings.Join(strings.Fields(scope), " ")
}

func buildRedirect(redirectURI string, params map[string]string) (string, error) {
	parsed, err := url.Parse(redirectURI)
	if err != nil {
		return "", err
	}
	query := parsed.Query()
	for key, value := range params {
		if value != "" {
			query.Set(key, value)
		}
	}
	parsed.RawQuery = query.Encode()
	return parsed.String(), nil
}

func redirectError(redirectURI, state, code, description string) *OAuthError {
	redirect, err := buildRedirect(redirectURI, map[string]string{
		"error": code, "error_description": description, "state": state,
	})
	if err != nil {
		return &OAuthError{Code: "invalid_request", Description: "invalid redirect_uri", Status: 400}
	}
	return &OAuthError{Code: code, Description: description, Status: 302, RedirectURL: redirect}
}

// 预留，用于后续 token 实现的错误映射。
