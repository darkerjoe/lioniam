// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: OAuth2/OIDC 显式协议 HTTP handler（M3 授权码/令牌/JWKS/发现文档）
// +----------------------------------------------------------------------
package protocol

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	oauthservice "github.com/darkerjoe/lioniam/oauth/service"
	"github.com/darkerjoe/lioniam/platform/crypto"
)

const sessionCookieName = "lioniam_session"

// Handler 是 OAuth2/OIDC 标准端点的显式 HTTP handler。
type Handler struct {
	Issuer       string
	Service      *oauthservice.OAuthService
	Keys         crypto.KeyProvider
	SigningAlg   string
	CookieSecure bool
}

// NewHandler 创建协议 handler。
func NewHandler(issuer string, service *oauthservice.OAuthService, keys crypto.KeyProvider, signingAlg string) *Handler {
	if strings.TrimSpace(signingAlg) == "" {
		signingAlg = "RS256"
	}
	return &Handler{Issuer: issuer, Service: service, Keys: keys, SigningAlg: signingAlg}
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/.well-known/openid-configuration", "/.well-known/oauth-authorization-server":
		h.discovery(w, r)
	case "/oauth2/jwks":
		h.jwks(w, r)
	case "/oauth2/authorize":
		h.authorize(w, r)
	case "/oauth2/token":
		h.token(w, r)
	case "/oauth2/introspect":
		h.introspect(w, r)
	case "/oauth2/revoke":
		h.revoke(w, r)
	case "/oauth2/userinfo":
		h.userinfo(w, r)
	case "/oauth2/logout":
		h.logout(w, r)
	default:
		writeOAuthError(w, http.StatusNotFound, "invalid_request", "unknown endpoint")
	}
}

func (h *Handler) discovery(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeOAuthError(w, http.StatusMethodNotAllowed, "invalid_request", "method not allowed")
		return
	}
	issuer := strings.TrimRight(h.Issuer, "/")
	algorithms := []string{h.SigningAlg}
	if h.Keys != nil {
		if keys, err := h.Keys.Keys(r.Context()); err == nil && len(keys) > 0 {
			algorithms = []string{}
			seen := map[string]bool{}
			for _, key := range keys {
				if !seen[key.Algorithm] {
					seen[key.Algorithm] = true
					algorithms = append(algorithms, key.Algorithm)
				}
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                                         issuer,
		"authorization_endpoint":                         issuer + "/oauth2/authorize",
		"token_endpoint":                                 issuer + "/oauth2/token",
		"jwks_uri":                                       issuer + "/oauth2/jwks",
		"introspection_endpoint":                         issuer + "/oauth2/introspect",
		"revocation_endpoint":                            issuer + "/oauth2/revoke",
		"userinfo_endpoint":                              issuer + "/oauth2/userinfo",
		"end_session_endpoint":                           issuer + "/oauth2/logout",
		"response_types_supported":                       []string{"code"},
		"response_modes_supported":                       []string{"query"},
		"grant_types_supported":                          []string{"authorization_code", "refresh_token", "client_credentials"},
		"code_challenge_methods_supported":               []string{"S256"},
		"token_endpoint_auth_methods_supported":          []string{"client_secret_basic", "client_secret_post", "none"},
		"request_parameter_supported":                    false,
		"request_uri_parameter_supported":                false,
		"claims_parameter_supported":                     true,
		"authorization_response_iss_parameter_supported": false,
		"scopes_supported":                               []string{"openid", "profile", "email", "offline_access", "iam.runtime", "iam.admin", "iam.audit.write"},
		"acr_values_supported":                           []string{oauthservice.SupportedACR},
		"subject_types_supported":                        []string{"public"},
		"id_token_signing_alg_values_supported":          algorithms,
		"claims_supported":                               []string{"sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "email", "email_verified", "name", "given_name", "family_name", "middle_name", "nickname", "preferred_username", "profile", "picture", "website", "gender", "birthdate", "zoneinfo", "locale", "updated_at", "acr"},
	})
}

func (h *Handler) jwks(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeOAuthError(w, http.StatusMethodNotAllowed, "invalid_request", "method not allowed")
		return
	}
	if h.Keys == nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "signing key provider unavailable")
		return
	}
	keys, err := h.Keys.Keys(r.Context())
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "signing key unavailable")
		return
	}
	jwks := make([]any, 0, len(keys))
	for _, key := range keys {
		jwk, err := crypto.PublicJWK(key)
		if err != nil {
			writeOAuthError(w, http.StatusInternalServerError, "server_error", "signing key invalid")
			return
		}
		jwks = append(jwks, jwk)
	}
	writeJSON(w, http.StatusOK, map[string]any{"keys": jwks})
}

func (h *Handler) authorize(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeOAuthError(w, http.StatusMethodNotAllowed, "invalid_request", "method not allowed")
		return
	}
	if h.Service == nil {
		writeOAuthError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "oauth service unavailable")
		return
	}
	query := r.URL.Query()
	sessionToken := ""
	if cookie, err := r.Cookie(sessionCookieName); err == nil {
		sessionToken = cookie.Value
	}
	result, err := h.Service.Authorize(r.Context(), oauthservice.AuthorizeInput{
		RequestID: query.Get("request_id"), ClientID: query.Get("client_id"),
		RedirectURI: query.Get("redirect_uri"), ResponseType: query.Get("response_type"),
		Scope: query.Get("scope"), State: query.Get("state"), Nonce: query.Get("nonce"),
		CodeChallenge: query.Get("code_challenge"), CodeChallengeMethod: query.Get("code_challenge_method"),
		Prompt: query.Get("prompt"), MaxAge: query.Get("max_age"), Claims: query.Get("claims"),
		Request: query.Get("request"), RequestURI: query.Get("request_uri"),
	}, sessionToken)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	http.Redirect(w, r, result.RedirectURL, http.StatusFound)
}

func (h *Handler) token(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeOAuthError(w, http.StatusMethodNotAllowed, "invalid_request", "method not allowed")
		return
	}
	if h.Service == nil {
		writeOAuthError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "oauth service unavailable")
		return
	}
	contentType := strings.ToLower(r.Header.Get("Content-Type"))
	if !strings.HasPrefix(contentType, "application/x-www-form-urlencoded") {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "Content-Type must be application/x-www-form-urlencoded")
		return
	}
	if err := r.ParseForm(); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "invalid form body")
		return
	}
	clientID, clientSecret, method, authErr := parseClientAuth(r)
	if authErr != nil {
		setClientAuthChallenge(w, r, authErr.Code)
		writeOAuthError(w, authErr.Status, authErr.Code, authErr.Description)
		return
	}
	result, err := h.Service.Token(r.Context(), oauthservice.TokenInput{
		GrantType: r.PostForm.Get("grant_type"), Code: r.PostForm.Get("code"),
		RedirectURI: r.PostForm.Get("redirect_uri"), CodeVerifier: r.PostForm.Get("code_verifier"),
		RefreshToken: r.PostForm.Get("refresh_token"), Scope: r.PostForm.Get("scope"),
		ClientID: clientID, ClientSecret: clientSecret, ClientAuthMethod: method,
	})
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (h *Handler) introspect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeOAuthError(w, http.StatusMethodNotAllowed, "invalid_request", "method not allowed")
		return
	}
	if h.Service == nil {
		writeOAuthError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "oauth service unavailable")
		return
	}
	if !h.parseForm(w, r) {
		return
	}
	clientID, clientSecret, method, authErr := parseClientAuth(r)
	if authErr != nil {
		setClientAuthChallenge(w, r, authErr.Code)
		writeOAuthError(w, authErr.Status, authErr.Code, authErr.Description)
		return
	}
	result, err := h.Service.Introspect(r.Context(), oauthservice.IntrospectInput{
		Token: r.PostForm.Get("token"), TokenTypeHint: r.PostForm.Get("token_type_hint"),
		ClientID: clientID, ClientSecret: clientSecret, ClientAuthMethod: method,
	})
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (h *Handler) revoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeOAuthError(w, http.StatusMethodNotAllowed, "invalid_request", "method not allowed")
		return
	}
	if h.Service == nil {
		writeOAuthError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "oauth service unavailable")
		return
	}
	if !h.parseForm(w, r) {
		return
	}
	clientID, clientSecret, method, authErr := parseClientAuth(r)
	if authErr != nil {
		setClientAuthChallenge(w, r, authErr.Code)
		writeOAuthError(w, authErr.Status, authErr.Code, authErr.Description)
		return
	}
	if err := h.Service.Revoke(r.Context(), oauthservice.RevokeInput{
		Token: r.PostForm.Get("token"), TokenTypeHint: r.PostForm.Get("token_type_hint"),
		ClientID: clientID, ClientSecret: clientSecret, ClientAuthMethod: method,
	}); err != nil {
		h.writeError(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
}

func (h *Handler) userinfo(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		writeOAuthError(w, http.StatusMethodNotAllowed, "invalid_request", "method not allowed")
		return
	}
	if h.Service == nil {
		writeOAuthError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "oauth service unavailable")
		return
	}
	authHeader := r.Header.Get("Authorization")
	token := ""
	if authHeader != "" {
		if !strings.HasPrefix(strings.ToLower(authHeader), "bearer ") {
			w.Header().Set("WWW-Authenticate", `Bearer realm="lioniam"`)
			writeOAuthError(w, http.StatusUnauthorized, "invalid_token", "access token is required")
			return
		}
		token = strings.TrimSpace(authHeader[len("Bearer "):])
	} else if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil {
			writeOAuthError(w, http.StatusBadRequest, "invalid_request", "invalid form body")
			return
		}
		token = strings.TrimSpace(r.PostForm.Get("access_token"))
	}
	if token == "" {
		// RFC 6750 §3.1: when no authentication information is provided, the
		// challenge should include a realm but no error code.
		w.Header().Set("WWW-Authenticate", `Bearer realm="lioniam"`)
		writeOAuthError(w, http.StatusUnauthorized, "invalid_token", "access token is required")
		return
	}
	result, err := h.Service.UserInfo(r.Context(), token)
	if err != nil {
		var oauthErr *oauthservice.OAuthError
		if errors.As(err, &oauthErr) && (oauthErr.Code == "invalid_token" || oauthErr.Code == "insufficient_scope") {
			w.Header().Set("WWW-Authenticate", `Bearer error="`+oauthErr.Code+`"`)
		}
		h.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (h *Handler) logout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		writeOAuthError(w, http.StatusMethodNotAllowed, "invalid_request", "method not allowed")
		return
	}
	if h.Service == nil {
		writeOAuthError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "oauth service unavailable")
		return
	}
	if err := r.ParseForm(); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "invalid form body")
		return
	}
	sessionToken := ""
	if cookie, err := r.Cookie(sessionCookieName); err == nil {
		sessionToken = cookie.Value
	}
	redirect, err := h.Service.Logout(r.Context(), oauthservice.LogoutInput{
		ClientID: formValue(r, "client_id"), PostLogoutRedirectURI: formValue(r, "post_logout_redirect_uri"),
		State: formValue(r, "state"), SessionToken: sessionToken,
	})
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	h.clearCookie(w, sessionCookieName)
	h.clearCookie(w, "lioniam_csrf")
	if redirect != "" {
		http.Redirect(w, r, redirect, http.StatusFound)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) parseForm(w http.ResponseWriter, r *http.Request) bool {
	contentType := strings.ToLower(r.Header.Get("Content-Type"))
	if !strings.HasPrefix(contentType, "application/x-www-form-urlencoded") {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "Content-Type must be application/x-www-form-urlencoded")
		return false
	}
	if err := r.ParseForm(); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "invalid form body")
		return false
	}
	return true
}

func parseClientAuth(r *http.Request) (string, string, string, *oauthservice.OAuthError) {
	if authHeader := r.Header.Get("Authorization"); strings.HasPrefix(strings.ToLower(authHeader), "basic ") {
		id, secret, ok := r.BasicAuth()
		if !ok || id == "" {
			return "", "", "", &oauthservice.OAuthError{Code: "invalid_client", Description: "client authentication failed", Status: http.StatusUnauthorized}
		}
		if r.PostForm.Get("client_secret") != "" || (r.PostForm.Get("client_id") != "" && r.PostForm.Get("client_id") != id) {
			return "", "", "", &oauthservice.OAuthError{Code: "invalid_request", Description: "multiple client authentication methods", Status: http.StatusBadRequest}
		}
		return id, secret, "client_secret_basic", nil
	}
	id := r.PostForm.Get("client_id")
	if secret := r.PostForm.Get("client_secret"); secret != "" {
		return id, secret, "client_secret_post", nil
	}
	return id, "", "none", nil
}

func formValue(r *http.Request, key string) string {
	if value := r.PostForm.Get(key); value != "" {
		return value
	}
	return r.URL.Query().Get(key)
}

func (h *Handler) clearCookie(w http.ResponseWriter, name string) {
	// #nosec G124 -- Secure follows LIONIAM_COOKIE_SECURE; production config requires true.
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: "", Path: "/", HttpOnly: true, Secure: h.CookieSecure,
		SameSite: http.SameSiteLaxMode, MaxAge: -1, Expires: time.Unix(0, 0),
	})
}

func (h *Handler) writeError(w http.ResponseWriter, r *http.Request, err error) {
	var oauthErr *oauthservice.OAuthError
	if errors.As(err, &oauthErr) {
		if oauthErr.RedirectURL != "" {
			http.Redirect(w, r, oauthErr.RedirectURL, http.StatusFound)
			return
		}
		status := oauthErr.Status
		if status == 0 {
			status = http.StatusBadRequest
		}
		setClientAuthChallenge(w, r, oauthErr.Code)
		writeOAuthError(w, status, oauthErr.Code, oauthErr.Description)
		return
	}
	writeOAuthError(w, http.StatusInternalServerError, "server_error", "oauth request failed")
}

// setClientAuthChallenge 按 RFC 6749 §5.2，对使用 HTTP Basic 的客户端认证失败响应
// 返回匹配认证方案的 WWW-Authenticate，避免客户端只能看到泛化错误。
func setClientAuthChallenge(w http.ResponseWriter, r *http.Request, code string) {
	if code != "invalid_client" {
		return
	}
	if authHeader := strings.ToLower(r.Header.Get("Authorization")); strings.HasPrefix(authHeader, "basic ") {
		w.Header().Set("WWW-Authenticate", `Basic realm="lioniam"`)
	}
}

func (h *Handler) notImplemented(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		writeOAuthError(w, http.StatusMethodNotAllowed, "invalid_request", "method not allowed")
		return
	}
	writeOAuthError(w, http.StatusNotImplemented, "temporarily_unavailable", "endpoint not implemented yet")
}

func writeOAuthError(w http.ResponseWriter, status int, code, description string) {
	writeJSON(w, status, map[string]string{
		"error":             code,
		"error_description": description,
	})
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
