// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM bootstrap/http_test
// +----------------------------------------------------------------------
package bootstrap

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/darkerjoe/lioniam/platform/config"
)

func newTestApplication(t *testing.T) *Application {
	t.Helper()
	cfg := config.Config{
		Env:         "development",
		HTTPAddr:    ":0",
		PublicURL:   "http://localhost",
		APIAudience: "lioniam-api",
	}
	app, err := New(context.Background(), cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(app.Close)
	return app
}

func TestHealthAndReady(t *testing.T) {
	app := newTestApplication(t)

	resp := httptest.NewRecorder()
	app.Handler.ServeHTTP(resp, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if resp.Code != http.StatusOK {
		t.Fatalf("health status = %d, want 200", resp.Code)
	}
	if got := resp.Header().Get("X-Request-ID"); got == "" {
		t.Fatal("missing X-Request-ID")
	}
	if got := resp.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options = %q", got)
	}

	resp = httptest.NewRecorder()
	app.Handler.ServeHTTP(resp, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if resp.Code != http.StatusServiceUnavailable {
		t.Fatalf("ready status = %d, want 503 without db", resp.Code)
	}
}

func TestAuthSessionUsesMVCEnvelopeFallback(t *testing.T) {
	app := newTestApplication(t)

	resp := httptest.NewRecorder()
	app.Handler.ServeHTTP(resp, httptest.NewRequest(http.MethodGet, "/v1/auth/session", nil))
	if resp.Code != http.StatusOK {
		t.Fatalf("session status = %d, want 200; body=%s", resp.Code, resp.Body.String())
	}
	var body struct {
		Code int `json:"code"`
		Data struct {
			Authenticated bool   `json:"authenticated"`
			CSRFToken     string `json:"csrf_token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode envelope: %v; body=%s", err, resp.Body.String())
	}
	if body.Code != 0 || body.Data.Authenticated || body.Data.CSRFToken == "" {
		t.Fatalf("unexpected session envelope: %s", resp.Body.String())
	}
	cookies := resp.Result().Cookies()
	if len(cookies) == 0 || cookies[0].Name != "lioniam_csrf" || cookies[0].HttpOnly == false {
		t.Fatalf("expected HttpOnly lioniam_csrf cookie, got %+v", cookies)
	}
}

func TestOAuthHandlerIsExplicitAndUsesStandardShapes(t *testing.T) {
	app := newTestApplication(t)

	discovery := httptest.NewRecorder()
	app.Handler.ServeHTTP(discovery, httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil))
	if discovery.Code != http.StatusOK {
		t.Fatalf("discovery status = %d, want 200", discovery.Code)
	}
	var discoveryBody map[string]any
	if err := json.Unmarshal(discovery.Body.Bytes(), &discoveryBody); err != nil {
		t.Fatalf("discovery decode: %v", err)
	}
	if _, ok := discoveryBody["issuer"]; !ok {
		t.Fatalf("discovery missing issuer: %s", discovery.Body.String())
	}
	if _, ok := discoveryBody["code"]; ok {
		t.Fatalf("discovery must not use Liongo envelope")
	}
	for _, field := range []string{"request_parameter_supported", "request_uri_parameter_supported"} {
		if enabled, ok := discoveryBody[field].(bool); !ok || enabled {
			t.Fatalf("discovery %s = %v, want false", field, discoveryBody[field])
		}
	}
	if enabled, ok := discoveryBody["claims_parameter_supported"].(bool); !ok || !enabled {
		t.Fatalf("discovery claims_parameter_supported = %v, want true", discoveryBody["claims_parameter_supported"])
	}
	responseModes, ok := discoveryBody["response_modes_supported"].([]any)
	if !ok || len(responseModes) != 1 || responseModes[0] != "query" {
		t.Fatalf("discovery response_modes_supported = %v, want [query]", discoveryBody["response_modes_supported"])
	}
	acrValues, ok := discoveryBody["acr_values_supported"].([]any)
	if !ok || len(acrValues) != 1 || acrValues[0] != "urn:lioniam:acr:password" {
		t.Fatalf("discovery acr_values_supported = %v, want [urn:lioniam:acr:password]", discoveryBody["acr_values_supported"])
	}
	claimsSupported, ok := discoveryBody["claims_supported"].([]any)
	if !ok {
		t.Fatalf("discovery claims_supported = %v, want array", discoveryBody["claims_supported"])
	}
	foundACRClaim := false
	for _, claim := range claimsSupported {
		if claim == "acr" {
			foundACRClaim = true
		}
	}
	if !foundACRClaim {
		t.Fatalf("discovery claims_supported missing acr: %v", discoveryBody["claims_supported"])
	}

	oauthMetadata := httptest.NewRecorder()
	app.Handler.ServeHTTP(oauthMetadata, httptest.NewRequest(http.MethodGet, "/.well-known/oauth-authorization-server", nil))
	if oauthMetadata.Code != http.StatusOK {
		t.Fatalf("oauth authorization server metadata status = %d, want 200", oauthMetadata.Code)
	}
	var metadataBody map[string]any
	if err := json.Unmarshal(oauthMetadata.Body.Bytes(), &metadataBody); err != nil {
		t.Fatalf("oauth metadata decode: %v", err)
	}
	if metadataBody["issuer"] != discoveryBody["issuer"] || metadataBody["token_endpoint"] != discoveryBody["token_endpoint"] {
		t.Fatalf("oauth metadata mismatch: %s", oauthMetadata.Body.String())
	}

	token := httptest.NewRecorder()
	app.Handler.ServeHTTP(token, httptest.NewRequest(http.MethodGet, "/oauth2/token", nil))
	if token.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /oauth2/token status = %d, want 405", token.Code)
	}
	var tokenBody map[string]any
	if err := json.Unmarshal(token.Body.Bytes(), &tokenBody); err != nil {
		t.Fatalf("token error decode: %v", err)
	}
	if _, ok := tokenBody["error"]; !ok {
		t.Fatalf("token should use OAuth error shape, got %s", token.Body.String())
	}
	if _, ok := tokenBody["code"]; ok {
		t.Fatalf("token must not use Liongo envelope")
	}
}

func TestRouteMethodNotAllowedDoesNotFallback(t *testing.T) {
	app := newTestApplication(t)

	resp := httptest.NewRecorder()
	app.Handler.ServeHTTP(resp, httptest.NewRequest(http.MethodPost, "/healthz", nil))
	if resp.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want 405", resp.Code)
	}
}
