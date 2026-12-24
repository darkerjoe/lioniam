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
	FlowService        *oauthservice.FlowService
	CookieSecure       bool
	SessionAbsoluteTTL time.Duration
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
func (c *AuthController) Login(ctx *mvc.Context) error {
	if c.Service == nil {
		return c.fail(ctx, domain.ErrUnavailable("auth service unavailable"))
	}
	if err := c.validateCSRF(ctx); err != nil {
		return c.fail(ctx, err)
	}
	result, err := c.Service.Login(ctx.Request.Ctx(), identityservice.LoginInput{
		Identifier: ctx.Input("identifier"),
		Password:   ctx.Input("password"),
		IP:         ctx.Request.ClientIp(),
		UserAgent:  ctx.Request.HR().UserAgent(),
	})
	if err != nil {
		return c.fail(ctx, err)
	}
	c.setCookie(ctx, SessionCookieName, result.SessionToken, c.sessionTTL())
	redirectTo := any(nil)
	if requestID := strings.TrimSpace(ctx.Input("request_id")); requestID != "" {
		redirectTo = "/oauth2/authorize?request_id=" + url.QueryEscape(requestID)
	}
	return c.ok(ctx, map[string]any{
		"user":        authUser(result.User),
		"redirect_to": redirectTo,
	})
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

// Register 提交注册申请。
func (c *AuthController) Register(ctx *mvc.Context) error {
	if c.Service == nil {
		return c.fail(ctx, domain.ErrUnavailable("auth service unavailable"))
	}
	if err := c.validateCSRF(ctx); err != nil {
		return c.fail(ctx, err)
	}
	result, err := c.Service.Register(ctx.Request.Ctx(), identityservice.RegisterInput{
		Email:             ctx.Input("email"),
		DisplayName:       ctx.Input("display_name"),
		RequestedTenantID: ctx.Input("requested_tenant_id"),
		SourceAppID:       ctx.Input("source_app_id"),
		IP:                ctx.Request.ClientIp(),
	})
	if err != nil {
		return c.fail(ctx, err)
	}
	return c.ok(ctx, map[string]any{"request_id": result.RequestID, "status": result.Status})
}

// Verify 验证注册邮箱。
func (c *AuthController) Verify(ctx *mvc.Context) error {
	if c.Service == nil {
		return c.fail(ctx, domain.ErrUnavailable("auth service unavailable"))
	}
	if err := c.validateCSRF(ctx); err != nil {
		return c.fail(ctx, err)
	}
	result, err := c.Service.VerifyEmail(ctx.Request.Ctx(), ctx.Input("token"))
	if err != nil {
		return c.fail(ctx, err)
	}
	return c.ok(ctx, map[string]any{"request_id": result.RequestID, "status": result.Status})
}

// Activate 设置密码并激活账号。
func (c *AuthController) Activate(ctx *mvc.Context) error {
	if c.Service == nil {
		return c.fail(ctx, domain.ErrUnavailable("auth service unavailable"))
	}
	if err := c.validateCSRF(ctx); err != nil {
		return c.fail(ctx, err)
	}
	if err := c.Service.Activate(ctx.Request.Ctx(), ctx.Input("token"), ctx.Input("password")); err != nil {
		return c.fail(ctx, err)
	}
	return c.ok(ctx, map[string]any{"activated": true, "redirect_to": "/auth/login"})
}

// Forgot 请求密码重置邮件。
func (c *AuthController) Forgot(ctx *mvc.Context) error {
	if c.Service == nil {
		return c.fail(ctx, domain.ErrUnavailable("auth service unavailable"))
	}
	if err := c.validateCSRF(ctx); err != nil {
		return c.fail(ctx, err)
	}
	if err := c.Service.RequestPasswordReset(ctx.Request.Ctx(), ctx.Input("email"), ctx.Request.ClientIp()); err != nil {
		return c.fail(ctx, err)
	}
	return c.ok(ctx, map[string]any{"accepted": true})
}

// Reset 使用一次性令牌重置密码。
func (c *AuthController) Reset(ctx *mvc.Context) error {
	if c.Service == nil {
		return c.fail(ctx, domain.ErrUnavailable("auth service unavailable"))
	}
	if err := c.validateCSRF(ctx); err != nil {
		return c.fail(ctx, err)
	}
	if err := c.Service.ResetPassword(ctx.Request.Ctx(), ctx.Input("token"), ctx.Input("password")); err != nil {
		return c.fail(ctx, err)
	}
	return c.ok(ctx, map[string]any{"reset": true})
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
