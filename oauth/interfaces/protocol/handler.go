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

	oauthservice "github.com/darkerjoe/lioniam/oauth/service"
	"github.com/darkerjoe/lioniam/platform/crypto"
)

const sessionCookieName = "lioniam_session"

// Handler 是 OAuth2/OIDC 标准端点的显式 HTTP handler。
type Handler struct {
	Issuer     string
	Service    *oauthservice.OAuthService
	Keys       crypto.KeyProvider
	SigningAlg string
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
	case "/.well-known/openid-configuration":
		h.discovery(w, r)
	case "/oauth2/jwks":
		h.jwks(w, r)
	case "/oauth2/authorize":
		h.authorize(w, r)
	case "/oauth2/token":
		h.token(w, r)
	case "/oauth2/introspect", "/oauth2/revoke", "/oauth2/userinfo", "/oauth2/logout":
		h.notImplemented(w, r)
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
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                                issuer,
		"authorization_endpoint":                issuer + "/oauth2/authorize",
		"token_endpoint":                        issuer + "/oauth2/token",
		"jwks_uri":                              issuer + "/oauth2/jwks",
		"introspection_endpoint":                issuer + "/oauth2/introspect",
		"revocation_endpoint":                   issuer + "/oauth2/revoke",
		"userinfo_endpoint":                     issuer + "/oauth2/userinfo",
		"end_session_endpoint":                  issuer + "/oauth2/logout",
		"response_types_supported":              []string{"code"},
		"grant_types_supported":                 []string{"authorization_code", "refresh_token", "client_credentials"},
		"code_challenge_methods_supported":      []string{"S256"},
		"token_endpoint_auth_methods_supported": []string{"client_secret_basic", "client_secret_post", "none"},
		"scopes_supported":                      []string{"openid", "profile", "email", "offline_access", "iam.runtime", "iam.admin"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{h.SigningAlg},
		"claims_supported":                      []string{"sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "email", "email_verified", "name"},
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
	key, err := h.Keys.Current(r.Context())
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "signing key unavailable")
		return
	}
	jwk, err := crypto.PublicJWK(key)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "signing key invalid")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"keys": []any{jwk}})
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
	clientID, clientSecret, method := "", "", string(applicationAuthNone)
	if authHeader := r.Header.Get("Authorization"); strings.HasPrefix(strings.ToLower(authHeader), "basic ") {
		id, secret, ok := r.BasicAuth()
		if !ok || id == "" {
			writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "client authentication failed")
			return
		}
		if r.PostForm.Get("client_secret") != "" || (r.PostForm.Get("client_id") != "" && r.PostForm.Get("client_id") != id) {
			writeOAuthError(w, http.StatusBadRequest, "invalid_request", "multiple client authentication methods")
			return
		}
		clientID, clientSecret, method = id, secret, "client_secret_basic"
	} else {
		clientID = r.PostForm.Get("client_id")
		if secret := r.PostForm.Get("client_secret"); secret != "" {
			clientSecret, method = secret, "client_secret_post"
		}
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
		writeOAuthError(w, status, oauthErr.Code, oauthErr.Description)
		return
	}
	writeOAuthError(w, http.StatusInternalServerError, "server_error", "oauth request failed")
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

type applicationAuthMethod string

const (
	applicationAuthNone applicationAuthMethod = "none"
)
