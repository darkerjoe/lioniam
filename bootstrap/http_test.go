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

func TestOAuthHandlerIsExplicitAndUsesStandardError(t *testing.T) {
	app := newTestApplication(t)

	for _, path := range []string{"/oauth2/token", "/.well-known/openid-configuration"} {
		resp := httptest.NewRecorder()
		app.Handler.ServeHTTP(resp, httptest.NewRequest(http.MethodGet, path, nil))
		if resp.Code != http.StatusNotImplemented {
			t.Fatalf("%s status = %d, want 501", path, resp.Code)
		}
		var body map[string]any
		if err := json.Unmarshal(resp.Body.Bytes(), &body); err != nil {
			t.Fatalf("%s decode: %v", path, err)
		}
		if _, ok := body["error"]; !ok {
			t.Fatalf("%s should use OAuth error shape, got %s", path, resp.Body.String())
		}
		if _, ok := body["code"]; ok {
			t.Fatalf("%s must not use Liongo envelope", path)
		}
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
