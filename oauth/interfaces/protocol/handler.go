// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: OAuth2/OIDC 显式协议 handler 骨架（M3 实现协议逻辑）
// +----------------------------------------------------------------------
package protocol

import (
	"encoding/json"
	"net/http"
)

// Handler 是 OAuth2/OIDC 标准端点的显式 HTTP handler。
// M1 只实现顶层路由位：所有标准端点返回标准 OAuth 错误结构，不进入 Liongo DDD/MVC 信封。
// M3 将按端点替换为完整实现。
type Handler struct {
	Issuer string
}

// NewHandler 创建协议 handler。
func NewHandler(issuer string) *Handler {
	return &Handler{Issuer: issuer}
}

// ServeHTTP 按标准路径分发；未识别路径返回 404。
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/.well-known/openid-configuration" {
		h.notImplemented(w, r)
		return
	}
	switch r.URL.Path {
	case "/oauth2/jwks",
		"/oauth2/authorize",
		"/oauth2/token",
		"/oauth2/introspect",
		"/oauth2/revoke",
		"/oauth2/userinfo",
		"/oauth2/logout":
		h.notImplemented(w, r)
	default:
		writeOAuthError(w, http.StatusNotFound, "invalid_request", "unknown endpoint")
	}
}

func (h *Handler) notImplemented(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		writeOAuthError(w, http.StatusMethodNotAllowed, "invalid_request", "method not allowed")
		return
	}
	writeOAuthError(w, http.StatusNotImplemented, "temporarily_unavailable", "OAuth protocol handler is not implemented in M1")
}

func writeOAuthError(w http.ResponseWriter, status int, code, description string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":             code,
		"error_description": description,
	})
}
