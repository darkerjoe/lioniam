// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: 认证前端 MVC 控制器（M2：Cookie/CSRF + JSON API）
// +----------------------------------------------------------------------
package interfaces

import (
	"context"
	"crypto/subtle"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/darkerjoe/liongo/core"
	"github.com/darkerjoe/liongo/mvc"
	"github.com/darkerjoe/lioniam/identity/domain"
	identityservice "github.com/darkerjoe/lioniam/identity/service"
	oauthservice "github.com/darkerjoe/lioniam/oauth/service"
	"github.com/darkerjoe/lioniam/platform/crypto"
	"github.com/darkerjoe/lioniam/platform/response"
)

const (
	SessionCookieName = "lioniam_session"
	CSRFCookieName    = "lioniam_csrf"
	CSRFHeaderName    = "X-CSRF-Token"
)

// AuthController 是 /v1/auth/* 的 MVC 控制器。
type AuthController struct {
	Service            *identityservice.AuthService
	Authentication     AuthenticationService
	AccountBinding     AccountBindingService
	SessionReader      SessionReader
	FlowService        *oauthservice.FlowService
	CookieSecure       bool
	SessionAbsoluteTTL time.Duration
	PublicURL          string
}

// Session 返回当前会话与 CSRF token；未登录也签发 CSRF。
func (c *AuthController) Session(ctx *mvc.Context) error {
	csrfToken, err := c.ensureCSRF(ctx)
	if err != nil {
		return c.fail(ctx, err)
	}
	data := map[string]any{
		"authenticated": false,
		"csrf_token":    csrfToken,
	}
	if token := c.sessionToken(ctx); token != "" && c.Service != nil {
		current, err := c.Service.CurrentSession(ctx.Request.Ctx(), token)
		if err == nil {
			data["authenticated"] = true
			data["user"] = authUser(current.User)
		} else {
			var appErr *domain.Error
			if !errors.As(err, &appErr) || appErr.BusinessCode == 41003 {
				c.clearCookie(ctx, SessionCookieName)
			}
		}
	}
	return c.ok(ctx, data)
}

// Flow 返回授权流程上下文；只暴露受控品牌字段与当前登录状态。
func (c *AuthController) Flow(ctx *mvc.Context) error {
	if c.FlowService == nil {
		return c.fail(ctx, domain.ErrUnavailable("oauth flow service unavailable"))
	}
	requestID := strings.TrimSpace(ctx.Query("request_id"))
	if requestID == "" {
		return c.fail(ctx, domain.ErrBadRequest("request_id is required"))
	}
	flow, err := c.FlowService.Get(ctx.Request.Ctx(), requestID, time.Now().UTC())
	if err != nil {
		if errors.Is(err, oauthservice.ErrFlowNotFound) {
			return c.fail(ctx, domain.NewError(41004, http.StatusNotFound, "authorization request not found"))
		}
		return c.fail(ctx, domain.ErrInternal(err))
	}
	loggedIn := false
	if token := c.sessionToken(ctx); token != "" && c.Service != nil {
		if _, err := c.Service.CurrentSession(ctx.Request.Ctx(), token); err == nil {
			loggedIn = true
		}
	}
	return c.ok(ctx, map[string]any{
		"request_id": flow.RequestID,
		"app": map[string]any{
			"app_id": flow.AppID, "slug": flow.AppSlug, "name": flow.AppName, "branding": flow.Branding,
		},
		"scopes":     flow.Scopes,
		"logged_in":  loggedIn,
		"expires_at": flow.ExpiresAt.Format(time.RFC3339Nano),
	})
}

// Login 校验密码并建立 IAM 会话。
// LoginPassword authenticates through the generic password driver and resumes
// the pending OAuth authorization request.
func (c *AuthController) LoginPassword(ctx *mvc.Context) error {
	if c.Authentication == nil {
		return c.fail(ctx, domain.ErrUnavailable("authentication service unavailable"))
	}
	if err := c.validateCSRF(ctx); err != nil {
		return c.fail(ctx, err)
	}
	requestID := strings.TrimSpace(ctx.Input("request_id"))
	appID, err := c.applicationFromRequest(ctx, requestID)
	if err != nil {
		return c.fail(ctx, err)
	}
	result, err := c.Authentication.LoginPassword(ctx.Request.Ctx(), identityservice.PasswordLoginInput{
		Identifier: ctx.Input("identifier"), Password: ctx.Input("password"),
		ApplicationID: appID, RequestID: requestID, IP: ctx.Request.ClientIp(),
		UserAgent: ctx.Request.HR().UserAgent(),
	})
	if err != nil {
		return c.fail(ctx, err)
	}
	c.setCookie(ctx, SessionCookieName, result.SessionToken, c.sessionTTL())
	redirectTo := any(nil)
	if result.RequestID != "" {
		redirectTo = "/oauth2/authorize?request_id=" + url.QueryEscape(result.RequestID)
	}
	return c.ok(ctx, map[string]any{"user": authUser(result.User), "redirect_to": redirectTo})
}

// Logout 销毁当前会话并清除 Cookie。
func (c *AuthController) Logout(ctx *mvc.Context) error {
	if err := c.validateCSRF(ctx); err != nil {
		return c.fail(ctx, err)
	}
	if c.Service != nil {
		if err := c.Service.Logout(ctx.Request.Ctx(), c.sessionToken(ctx)); err != nil {
			return c.fail(ctx, err)
		}
	}
	c.clearCookie(ctx, SessionCookieName)
	c.clearCookie(ctx, CSRFCookieName)
	return c.ok(ctx, map[string]any{})
}

// Activate 设置密码并激活账号。
func (c *AuthController) Activate(ctx *mvc.Context) error {
	if c.Authentication == nil {
		return c.fail(ctx, domain.ErrUnavailable("authentication service unavailable"))
	}
	if err := c.validateCSRF(ctx); err != nil {
		return c.fail(ctx, err)
	}
	if err := c.Authentication.ActivateInvitation(ctx.Request.Ctx(), ctx.Input("token"), ctx.Input("password")); err != nil {
		return c.fail(ctx, err)
	}
	return c.ok(ctx, map[string]any{"activated": true, "redirect_to": "/auth/login"})
}

// Forgot 请求密码重置邮件。
func (c *AuthController) Forgot(ctx *mvc.Context) error {
	if c.Authentication == nil {
		return c.fail(ctx, domain.ErrUnavailable("authentication service unavailable"))
	}
	if err := c.validateCSRF(ctx); err != nil {
		return c.fail(ctx, err)
	}
	if err := c.Authentication.RequestPasswordReset(ctx.Request.Ctx(), ctx.Input("email"), ctx.Request.ClientIp()); err != nil {
		return c.fail(ctx, err)
	}
	return c.ok(ctx, map[string]any{"accepted": true})
}

// Reset 使用一次性令牌重置密码。
func (c *AuthController) Reset(ctx *mvc.Context) error {
	if c.Authentication == nil {
		return c.fail(ctx, domain.ErrUnavailable("authentication service unavailable"))
	}
	if err := c.validateCSRF(ctx); err != nil {
		return c.fail(ctx, err)
	}
	if err := c.Authentication.ResetPassword(ctx.Request.Ctx(), ctx.Input("token"), ctx.Input("password")); err != nil {
		return c.fail(ctx, err)
	}
	return c.ok(ctx, map[string]any{"reset": true})
}

// Methods returns login methods enabled for the current authorization app.
func (c *AuthController) Methods(ctx *mvc.Context) error {
	if c.Authentication == nil {
		return c.fail(ctx, domain.ErrUnavailable("authentication service unavailable"))
	}
	requestID := strings.TrimSpace(ctx.Query("request_id"))
	appID, err := c.applicationFromRequest(ctx, requestID)
	if err != nil {
		return c.fail(ctx, err)
	}
	methods, err := c.Authentication.ListMethods(ctx.Request.Ctx(), appID)
	if err != nil {
		return c.fail(ctx, err)
	}
	return c.ok(ctx, map[string]any{"request_id": requestID, "methods": methods})
}

// StartSMS sends a one-time login code for the current authorization context.
func (c *AuthController) StartSMS(ctx *mvc.Context) error {
	if c.Authentication == nil {
		return c.fail(ctx, domain.ErrUnavailable("authentication service unavailable"))
	}
	if err := c.validateCSRF(ctx); err != nil {
		return c.fail(ctx, err)
	}
	requestID := strings.TrimSpace(ctx.Input("request_id"))
	appID, err := c.applicationFromRequest(ctx, requestID)
	if err != nil {
		return c.fail(ctx, err)
	}
	result, err := c.Authentication.StartSMS(ctx.Request.Ctx(), identityservice.SMSStartInput{
		ApplicationID: appID, ProviderKey: ctx.Input("provider"), Phone: ctx.Input("phone"),
		RequestID: requestID, IP: ctx.Request.ClientIp(),
	})
	if err != nil {
		return c.fail(ctx, err)
	}
	return c.ok(ctx, map[string]any{
		"challenge_id": result.ChallengeID,
		"expires_at":   result.ExpiresAt.Format(time.RFC3339Nano),
	})
}

// LoginSMS completes a one-time SMS challenge and establishes an IAM session.
func (c *AuthController) LoginSMS(ctx *mvc.Context) error {
	if c.Authentication == nil {
		return c.fail(ctx, domain.ErrUnavailable("authentication service unavailable"))
	}
	if err := c.validateCSRF(ctx); err != nil {
		return c.fail(ctx, err)
	}
	result, err := c.Authentication.LoginSMS(ctx.Request.Ctx(), identityservice.SMSLoginInput{
		ChallengeID: ctx.Input("challenge_id"), Code: ctx.Input("code"),
		IP: ctx.Request.ClientIp(), UserAgent: ctx.Request.HR().UserAgent(),
	})
	if err != nil {
		return c.fail(ctx, err)
	}
	c.setCookie(ctx, SessionCookieName, result.SessionToken, c.sessionTTL())
	redirectTo := any(nil)
	if result.RequestID != "" {
		redirectTo = "/oauth2/authorize?request_id=" + url.QueryEscape(result.RequestID)
	}
	return c.ok(ctx, map[string]any{"user": authUser(result.User), "redirect_to": redirectTo})
}

// StartWeChat returns a WeChat authorization URL for the current authorization context.
func (c *AuthController) StartWeChat(ctx *mvc.Context) error {
	if c.Authentication == nil {
		return c.fail(ctx, domain.ErrUnavailable("authentication service unavailable"))
	}
	requestID := strings.TrimSpace(ctx.Query("request_id"))
	appID, err := c.applicationFromRequest(ctx, requestID)
	if err != nil {
		return c.fail(ctx, err)
	}
	if appID == "" {
		return c.fail(ctx, domain.ErrBadRequest("request_id is required for wechat login"))
	}
	callback := strings.TrimRight(c.PublicURL, "/") + "/v1/auth/wechat/callback"
	if strings.TrimSpace(c.PublicURL) == "" {
		return c.fail(ctx, domain.ErrUnavailable("public callback url is not configured"))
	}
	result, err := c.Authentication.StartWeChatLogin(ctx.Request.Ctx(), identityservice.WeChatStartInput{
		ApplicationID: appID, ProviderKey: ctx.Query("provider"), RequestID: requestID,
		RedirectURI: callback, IP: ctx.Request.ClientIp(),
	})
	if err != nil {
		return c.fail(ctx, err)
	}
	return c.ok(ctx, map[string]any{
		"authorization_url": result.AuthorizationURL,
		"challenge_id":      result.ChallengeID,
		"expires_at":        result.ExpiresAt.Format(time.RFC3339Nano),
	})
}

// WeChatCallback completes the WeChat redirect and resumes the OAuth authorization flow.
func (c *AuthController) WeChatCallback(ctx *mvc.Context) error {
	if c.Authentication == nil {
		return c.fail(ctx, domain.ErrUnavailable("authentication service unavailable"))
	}
	result, err := c.Authentication.CompleteWeChatLogin(ctx.Request.Ctx(), identityservice.WeChatLoginInput{
		State: ctx.Query("state"), Code: ctx.Query("code"),
		IP: ctx.Request.ClientIp(), UserAgent: ctx.Request.HR().UserAgent(),
	})
	if err != nil {
		return c.fail(ctx, err)
	}
	c.setCookie(ctx, SessionCookieName, result.SessionToken, c.sessionTTL())
	location := "/auth/login"
	if result.RequestID != "" {
		location = "/oauth2/authorize?request_id=" + url.QueryEscape(result.RequestID)
	}
	http.Redirect(ctx.Request.RW(), ctx.Request.HR(), location, http.StatusFound)
	return mvc.ErrHandled
}

// Handoff consumes an enrollment ticket, establishes an IAM session and resumes authorization.
func (c *AuthController) Handoff(ctx *mvc.Context) error {
	if c.Authentication == nil {
		return c.fail(ctx, domain.ErrUnavailable("authentication service unavailable"))
	}
	result, err := c.Authentication.CompleteEnrollmentHandoff(ctx.Request.Ctx(), identityservice.EnrollmentHandoffInput{
		Ticket: ctx.Query("ticket"), RequestID: ctx.Query("request_id"),
		IP: ctx.Request.ClientIp(), UserAgent: ctx.Request.HR().UserAgent(),
	})
	if err != nil {
		return c.fail(ctx, err)
	}
	c.setCookie(ctx, SessionCookieName, result.SessionToken, c.sessionTTL())
	location := "/auth/login"
	if result.RequestID != "" {
		location = "/oauth2/authorize?request_id=" + url.QueryEscape(result.RequestID)
	}
	http.Redirect(ctx.Request.RW(), ctx.Request.HR(), location, http.StatusFound)
	return mvc.ErrHandled
}

func (c *AuthController) applicationFromRequest(ctx *mvc.Context, requestID string) (string, error) {
	if requestID == "" {
		return "", nil
	}
	if c.FlowService == nil {
		return "", domain.ErrUnavailable("oauth flow service unavailable")
	}
	flow, err := c.FlowService.Get(ctx.Request.Ctx(), requestID, time.Now().UTC())
	if err != nil {
		if errors.Is(err, oauthservice.ErrFlowNotFound) {
			return "", domain.NewError(41004, http.StatusNotFound, "authorization request not found")
		}
		return "", domain.ErrInternal(err)
	}
	return flow.AppID, nil
}

func (c *AuthController) ok(ctx *mvc.Context, data any) error {
	return c.write(ctx, http.StatusOK, 0, "ok", data)
}

func (c *AuthController) fail(ctx *mvc.Context, err error) error {
	status := http.StatusInternalServerError
	code := 50000
	message := "internal server error"
	if mappedStatus, mappedCode, mappedMessage, ok := response.DomainErrorParts(err); ok {
		status, code, message = mappedStatus, mappedCode, mappedMessage
	}
	return c.write(ctx, status, code, message, nil)
}

func (c *AuthController) write(ctx *mvc.Context, status, code int, message string, data any) error {
	w := ctx.Request.RW()
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	env := core.Envelope{
		Code:    code,
		Message: message,
		Data:    data,
		TraceID: w.Header().Get("X-Request-ID"),
	}
	if err := ctx.JSON(status, env); err != nil {
		return err
	}
	return mvc.ErrHandled
}

func authUser(user domain.User) map[string]any {
	return map[string]any{
		"id":           user.ID(),
		"display_name": user.DisplayName(),
		"email":        user.Email(),
	}
}

// AuthenticationService is the driver-based authentication service used by
// browser endpoints. It is an interface to keep the controller testable.
// SessionReader resolves the current browser session for account management.
type SessionReader interface {
	CurrentSession(ctx context.Context, sessionToken string) (identityservice.SessionUser, error)
}

// AccountBindingService manages logged-in users' authenticators.
type AccountBindingService interface {
	ListAuthenticators(ctx context.Context, userID string) ([]domain.Authenticator, error)
	StartSMSBinding(ctx context.Context, input identityservice.SMSBindingStartInput) (identityservice.SMSStartResult, error)
	CompleteSMSBinding(ctx context.Context, input identityservice.SMSBindingCompleteInput) (domain.Authenticator, error)
	StartWeChatBinding(ctx context.Context, input identityservice.WeChatBindingStartInput) (identityservice.WeChatStartResult, error)
	CompleteWeChatBinding(ctx context.Context, input identityservice.WeChatBindingCompleteInput) (domain.Authenticator, error)
	StartEmailBinding(ctx context.Context, input identityservice.EmailBindingStartInput) (identityservice.EmailBindingStartResult, error)
	CompleteEmailBinding(ctx context.Context, input identityservice.EmailBindingCompleteInput) (domain.Authenticator, error)
	RemoveAuthenticator(ctx context.Context, userID, authenticatorID, ip string) error
}

type AuthenticationService interface {
	ListMethods(ctx context.Context, applicationID string) ([]string, error)
	LoginPassword(ctx context.Context, input identityservice.PasswordLoginInput) (identityservice.LoginResult, error)
	BootstrapPasswordUser(ctx context.Context, email, displayName, password string) (domain.User, error)
	StartSMS(ctx context.Context, input identityservice.SMSStartInput) (identityservice.SMSStartResult, error)
	LoginSMS(ctx context.Context, input identityservice.SMSLoginInput) (identityservice.LoginResult, error)
	StartWeChatLogin(ctx context.Context, input identityservice.WeChatStartInput) (identityservice.WeChatStartResult, error)
	CompleteWeChatLogin(ctx context.Context, input identityservice.WeChatLoginInput) (identityservice.LoginResult, error)
	CompleteEnrollmentHandoff(ctx context.Context, input identityservice.EnrollmentHandoffInput) (identityservice.LoginResult, error)
	RequestPasswordReset(ctx context.Context, email, ip string) error
	ResetPassword(ctx context.Context, rawToken, password string) error
	ActivateInvitation(ctx context.Context, rawToken, password string) error
}

func (c *AuthController) Authenticators(ctx *mvc.Context) error {
	if c.AccountBinding == nil {
		return c.fail(ctx, domain.ErrUnavailable("account binding service unavailable"))
	}
	userID, err := c.currentUserID(ctx)
	if err != nil {
		return c.fail(ctx, err)
	}
	items, err := c.AccountBinding.ListAuthenticators(ctx.Request.Ctx(), userID)
	if err != nil {
		return c.fail(ctx, err)
	}
	result := make([]map[string]any, 0, len(items))
	for _, item := range items {
		result = append(result, authenticatorResponse(item))
	}
	return c.ok(ctx, map[string]any{"items": result})
}

func (c *AuthController) StartSMSBinding(ctx *mvc.Context) error {
	if c.AccountBinding == nil {
		return c.fail(ctx, domain.ErrUnavailable("account binding service unavailable"))
	}
	if err := c.validateCSRF(ctx); err != nil {
		return c.fail(ctx, err)
	}
	userID, err := c.currentUserID(ctx)
	if err != nil {
		return c.fail(ctx, err)
	}
	result, err := c.AccountBinding.StartSMSBinding(ctx.Request.Ctx(), identityservice.SMSBindingStartInput{
		UserID: userID, Phone: ctx.Input("phone"), RequestID: ctx.Input("request_id"), IP: ctx.Request.ClientIp(),
	})
	if err != nil {
		return c.fail(ctx, err)
	}
	return c.ok(ctx, map[string]any{"challenge_id": result.ChallengeID, "expires_at": result.ExpiresAt.Format(time.RFC3339Nano)})
}

func (c *AuthController) CompleteSMSBinding(ctx *mvc.Context) error {
	if c.AccountBinding == nil {
		return c.fail(ctx, domain.ErrUnavailable("account binding service unavailable"))
	}
	if err := c.validateCSRF(ctx); err != nil {
		return c.fail(ctx, err)
	}
	userID, err := c.currentUserID(ctx)
	if err != nil {
		return c.fail(ctx, err)
	}
	result, err := c.AccountBinding.CompleteSMSBinding(ctx.Request.Ctx(), identityservice.SMSBindingCompleteInput{
		UserID: userID, ChallengeID: ctx.Input("challenge_id"), Code: ctx.Input("code"), IP: ctx.Request.ClientIp(),
	})
	if err != nil {
		return c.fail(ctx, err)
	}
	return c.ok(ctx, authenticatorResponse(result))
}

func (c *AuthController) StartWeChatBinding(ctx *mvc.Context) error {
	if c.AccountBinding == nil {
		return c.fail(ctx, domain.ErrUnavailable("account binding service unavailable"))
	}
	if err := c.validateCSRF(ctx); err != nil {
		return c.fail(ctx, err)
	}
	userID, err := c.currentUserID(ctx)
	if err != nil {
		return c.fail(ctx, err)
	}
	if strings.TrimSpace(c.PublicURL) == "" {
		return c.fail(ctx, domain.ErrUnavailable("public callback url is not configured"))
	}
	callback := strings.TrimRight(c.PublicURL, "/") + "/v1/auth/account/authenticators/wechat/callback"
	result, err := c.AccountBinding.StartWeChatBinding(ctx.Request.Ctx(), identityservice.WeChatBindingStartInput{
		UserID: userID, ProviderKey: ctx.Input("provider"), RedirectURI: callback, IP: ctx.Request.ClientIp(),
	})
	if err != nil {
		return c.fail(ctx, err)
	}
	return c.ok(ctx, map[string]any{
		"authorization_url": result.AuthorizationURL,
		"challenge_id":      result.ChallengeID,
		"expires_at":        result.ExpiresAt.Format(time.RFC3339Nano),
	})
}

func (c *AuthController) WeChatBindingCallback(ctx *mvc.Context) error {
	if c.AccountBinding == nil {
		return c.fail(ctx, domain.ErrUnavailable("account binding service unavailable"))
	}
	userID, err := c.currentUserID(ctx)
	if err == nil {
		_, err = c.AccountBinding.CompleteWeChatBinding(ctx.Request.Ctx(), identityservice.WeChatBindingCompleteInput{
			UserID: userID, State: ctx.Query("state"), Code: ctx.Query("code"), IP: ctx.Request.ClientIp(),
		})
	}
	status := "success"
	if err != nil {
		status = "error"
	}
	http.Redirect(ctx.Request.RW(), ctx.Request.HR(), "/auth/account?bind=wechat&status="+status, http.StatusFound)
	return mvc.ErrHandled
}

func (c *AuthController) StartEmailBinding(ctx *mvc.Context) error {
	if c.AccountBinding == nil {
		return c.fail(ctx, domain.ErrUnavailable("account binding service unavailable"))
	}
	if err := c.validateCSRF(ctx); err != nil {
		return c.fail(ctx, err)
	}
	userID, err := c.currentUserID(ctx)
	if err != nil {
		return c.fail(ctx, err)
	}
	result, err := c.AccountBinding.StartEmailBinding(ctx.Request.Ctx(), identityservice.EmailBindingStartInput{
		UserID: userID, Email: ctx.Input("email"), IP: ctx.Request.ClientIp(),
	})
	if err != nil {
		return c.fail(ctx, err)
	}
	return c.ok(ctx, map[string]any{"challenge_id": result.ChallengeID, "expires_at": result.ExpiresAt.Format(time.RFC3339Nano)})
}

func (c *AuthController) CompleteEmailBinding(ctx *mvc.Context) error {
	if c.AccountBinding == nil {
		return c.fail(ctx, domain.ErrUnavailable("account binding service unavailable"))
	}
	if err := c.validateCSRF(ctx); err != nil {
		return c.fail(ctx, err)
	}
	userID, err := c.currentUserID(ctx)
	if err != nil {
		return c.fail(ctx, err)
	}
	result, err := c.AccountBinding.CompleteEmailBinding(ctx.Request.Ctx(), identityservice.EmailBindingCompleteInput{
		UserID: userID, ChallengeID: ctx.Input("challenge_id"), Code: ctx.Input("code"), IP: ctx.Request.ClientIp(),
	})
	if err != nil {
		return c.fail(ctx, err)
	}
	return c.ok(ctx, authenticatorResponse(result))
}

func (c *AuthController) RemoveAuthenticator(ctx *mvc.Context) error {
	if c.AccountBinding == nil {
		return c.fail(ctx, domain.ErrUnavailable("account binding service unavailable"))
	}
	if err := c.validateCSRF(ctx); err != nil {
		return c.fail(ctx, err)
	}
	userID, err := c.currentUserID(ctx)
	if err != nil {
		return c.fail(ctx, err)
	}
	if err := c.AccountBinding.RemoveAuthenticator(ctx.Request.Ctx(), userID, ctx.Arg(0), ctx.Request.ClientIp()); err != nil {
		return c.fail(ctx, err)
	}
	return c.ok(ctx, map[string]any{"removed": true})
}

func (c *AuthController) currentUserID(ctx *mvc.Context) (string, error) {
	reader := c.SessionReader
	if reader == nil && c.Service != nil {
		reader = c.Service
	}
	if reader == nil {
		return "", domain.ErrUnavailable("session service unavailable")
	}
	token := c.sessionToken(ctx)
	if token == "" {
		return "", domain.ErrSessionInvalid()
	}
	current, err := reader.CurrentSession(ctx.Request.Ctx(), token)
	if err != nil {
		return "", err
	}
	return current.User.ID(), nil
}

func authenticatorResponse(item domain.Authenticator) map[string]any {
	return map[string]any{
		"id": item.ID, "method": item.Method, "driver": item.Driver, "provider_id": item.ProviderID,
		"identifier": item.Identifier, "status": item.Status, "verified_at": item.VerifiedAt,
		"last_used_at": item.LastUsedAt, "created_at": item.CreatedAt,
	}
}

func (c *AuthController) sessionToken(ctx *mvc.Context) string {
	cookie, err := ctx.Request.HR().Cookie(SessionCookieName)
	if err != nil {
		return ""
	}
	return cookie.Value
}

func (c *AuthController) sessionTTL() time.Duration {
	if c.SessionAbsoluteTTL > 0 {
		return c.SessionAbsoluteTTL
	}
	return 12 * time.Hour
}

func (c *AuthController) ensureCSRF(ctx *mvc.Context) (string, error) {
	r := ctx.Request.HR()
	if cookie, err := r.Cookie(CSRFCookieName); err == nil && cookie.Value != "" {
		return cookie.Value, nil
	}
	token, err := crypto.RandomToken()
	if err != nil {
		return "", domain.ErrInternal(err)
	}
	c.setCookie(ctx, CSRFCookieName, token, c.sessionTTL())
	return token, nil
}

func (c *AuthController) validateCSRF(ctx *mvc.Context) error {
	if err := validateOrigin(ctx.Request.HR()); err != nil {
		return err
	}
	cookie, err := ctx.Request.HR().Cookie(CSRFCookieName)
	if err != nil || cookie.Value == "" {
		return domain.ErrForbidden("invalid csrf token")
	}
	header := ctx.Request.HR().Header.Get(CSRFHeaderName)
	if header == "" || subtle.ConstantTimeCompare([]byte(header), []byte(cookie.Value)) != 1 {
		return domain.ErrForbidden("invalid csrf token")
	}
	return nil
}

func validateOrigin(r *http.Request) error {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return nil
	}
	parsed, err := url.Parse(origin)
	if err != nil || parsed.Host == "" || !strings.EqualFold(parsed.Host, r.Host) {
		return domain.ErrForbidden("invalid origin")
	}
	return nil
}

func (c *AuthController) setCookie(ctx *mvc.Context, name, value string, ttl time.Duration) {
	maxAge := int(ttl.Seconds())
	// #nosec G124 -- Secure follows LIONIAM_COOKIE_SECURE; production config requires true.
	http.SetCookie(ctx.Request.RW(), &http.Cookie{
		Name: name, Value: value, Path: "/", HttpOnly: true, Secure: c.CookieSecure,
		SameSite: http.SameSiteLaxMode, MaxAge: maxAge, Expires: time.Now().Add(ttl),
	})
}

func (c *AuthController) clearCookie(ctx *mvc.Context, name string) {
	// #nosec G124 -- Secure follows LIONIAM_COOKIE_SECURE; production config requires true.
	http.SetCookie(ctx.Request.RW(), &http.Cookie{
		Name: name, Value: "", Path: "/", HttpOnly: true, Secure: c.CookieSecure,
		SameSite: http.SameSiteLaxMode, MaxAge: -1, Expires: time.Unix(0, 0),
	})
}
