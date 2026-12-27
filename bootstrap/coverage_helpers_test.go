// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Bootstrap middleware and service wiring helper tests
// +----------------------------------------------------------------------
package bootstrap

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/darkerjoe/lioniam/platform/config"
)

func TestBootstrapHTTPMiddlewareCoverage(t *testing.T) {
	next := http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		_, _ = rw.Write([]byte("ok"))
	})
	headers := securityHeaders(next)
	recorder := httptest.NewRecorder()
	headers.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/", nil))
	if recorder.Code != http.StatusOK || recorder.Header().Get("X-Content-Type-Options") != "nosniff" ||
		recorder.Header().Get("X-Frame-Options") != "DENY" ||
		recorder.Header().Get("Content-Security-Policy") == "" ||
		recorder.Header().Get("Permissions-Policy") == "" {
		t.Fatalf("security headers = %+v", recorder.Header())
	}

	requestIDHandler := requestID(next)
	recorder = httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.Header.Set("X-Request-ID", "provided-request-id")
	requestIDHandler.ServeHTTP(recorder, request)
	if recorder.Header().Get("X-Request-ID") != "provided-request-id" {
		t.Fatalf("provided request id = %q", recorder.Header().Get("X-Request-ID"))
	}
	recorder = httptest.NewRecorder()
	requestIDHandler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/", nil))
	if recorder.Header().Get("X-Request-ID") == "" {
		t.Fatal("generated request id is empty")
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	noLogger := accessLog(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		_, _ = rw.Write([]byte("body"))
	}), nil)
	recorder = httptest.NewRecorder()
	noLogger.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/", nil))
	if recorder.Code != http.StatusOK {
		t.Fatalf("no-logger access status = %d", recorder.Code)
	}
	withLogger := accessLog(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusTeapot)
		_, _ = rw.Write([]byte("body"))
	}), logger)
	recorder = httptest.NewRecorder()
	withLogger.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/logged", nil))
	if recorder.Code != http.StatusTeapot {
		t.Fatalf("logged access status = %d", recorder.Code)
	}

	panicHandler := recoverer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic("boom")
	}), nil)
	recorder = httptest.NewRecorder()
	panicHandler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/", nil))
	if recorder.Code != http.StatusInternalServerError || recorder.Body.String() != "internal server error\n" {
		t.Fatalf("recoverer response = %d %q", recorder.Code, recorder.Body.String())
	}
	loggedPanic := recoverer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic("logged boom")
	}), logger)
	recorder = httptest.NewRecorder()
	loggedPanic.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/", nil))
	if recorder.Code != http.StatusInternalServerError {
		t.Fatalf("logged recoverer status = %d", recorder.Code)
	}
}

func TestBootstrapServiceHelpersWithoutDatabase(t *testing.T) {
	cfg := config.Config{HistoryMode: config.HistoryModeShadow}
	if registry := newServiceRegistry(); registry == nil {
		t.Fatal("newServiceRegistry returned nil")
	}
	if store := newHistoryStore(nil, cfg); store == nil {
		t.Fatal("newHistoryStore returned nil")
	}
	if store := newHistoryStore(nil, config.Config{}); store == nil {
		t.Fatal("legacy newHistoryStore returned nil")
	}
	queryChecks := []func() error{
		func() error { _, err := newRoleQuery(nil); return err },
		func() error { _, err := newPlatformAdminQuery(nil); return err },
		func() error { _, err := newRoleBindingQuery(nil); return err },
		func() error { _, err := newGrantQuery(nil); return err },
		func() error { _, err := newApplicationQuery(nil); return err },
		func() error { _, err := newApplicationEventQuery(nil, cfg); return err },
		func() error { _, err := newApplicationRequestQuery(nil); return err },
		func() error { _, err := newUserQuery(nil); return err },
		func() error { _, err := newRegistrationQuery(nil); return err },
		func() error { _, err := newOAuthFlowService(nil); return err },
		func() error { _, err := newAuditQueryService(nil); return err },
		func() error { _, err := newAuthzService(nil); return err },
		func() error { _, err := newInvitationQuery(nil); return err },
		func() error { _, err := newMemberQuery(nil); return err },
		func() error { _, err := newTenantQuery(nil); return err },
		func() error { _, err := newAuthService(nil, cfg, nil, nil); return err },
		func() error { _, err := newApplicationService(nil, cfg); return err },
		func() error { _, err := newOAuthService(nil, cfg, nil, nil, nil, nil); return err },
		func() error { _, err := newTenancyService(nil, cfg, nil); return err },
	}
	for index, check := range queryChecks {
		if err := check(); err != nil {
			t.Fatalf("nil-pool helper %d: %v", index, err)
		}
	}
	if dispatcher, err := newMVCDispatcher(nil, nil); err != nil || dispatcher == nil {
		t.Fatalf("newMVCDispatcher = %+v, %v", dispatcher, err)
	}
}
