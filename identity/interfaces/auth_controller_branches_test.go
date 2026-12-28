// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Identity auth controller flow, reset, and CSRF branch tests
// +----------------------------------------------------------------------
package interfaces

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	identityservice "github.com/darkerjoe/lioniam/identity/service"
	oauthservice "github.com/darkerjoe/lioniam/oauth/service"
	"github.com/darkerjoe/lioniam/platform/ids"
)

type identityFlowBranchStore struct {
	record oauthservice.FlowRecord
	err    error
}

func (s *identityFlowBranchStore) FindFlow(context.Context, string, time.Time) (oauthservice.FlowRecord, error) {
	if s.err != nil {
		return oauthservice.FlowRecord{}, s.err
	}
	return s.record, nil
}

func TestIdentityAuthControllerForgotResetAndErrorBranches(t *testing.T) {
	ctx := context.Background()
	controller, dispatcher := newIdentityAuthController(t, ctx)
	dsn := os.Getenv("LIONIAM_TEST_DB_DSN")
	email := "controller-reset-" + ids.MustNew() + "@example.com"
	const password = "valid password 123"
	const newPassword = "new valid password 456"
	user, err := controller.Service.BootstrapActiveUser(ctx, email, "Reset User", password)
	if err != nil {
		t.Fatalf("bootstrap reset user: %v", err)
	}
	if recorder := identityAuthControllerRequest(t, dispatcher, http.MethodPost, "/auth/register",
		`{"email":"not-an-email","display_name":"Bad"}`, true); recorder.Code == http.StatusOK {
		t.Fatalf("invalid registration unexpectedly succeeded: %s", recorder.Body.String())
	}
	if recorder := identityAuthControllerRequest(t, dispatcher, http.MethodPost, "/auth/verify",
		`{"token":"invalid-verify-token"}`, true); recorder.Code == http.StatusOK {
		t.Fatalf("invalid verification unexpectedly succeeded: %s", recorder.Body.String())
	}
	if recorder := identityAuthControllerRequest(t, dispatcher, http.MethodPost, "/auth/activate",
		fmt.Sprintf(`{"token":"invalid-activation-token","password":%q}`, newPassword), true); recorder.Code == http.StatusOK {
		t.Fatalf("invalid activation unexpectedly succeeded: %s", recorder.Body.String())
	}
	recorder := identityAuthControllerRequest(t, dispatcher, http.MethodPost, "/auth/forgot",
		fmt.Sprintf(`{"email":%q}`, email), true)
	if recorder.Code != http.StatusOK {
		t.Fatalf("forgot status = %d, body=%s", recorder.Code, recorder.Body.String())
	}
	resetToken := identityControllerEmailToken(t, ctx, dsn, user.ID())
	recorder = identityAuthControllerRequest(t, dispatcher, http.MethodPost, "/auth/reset",
		fmt.Sprintf(`{"token":%q,"password":%q}`, resetToken, newPassword), true)
	if recorder.Code != http.StatusOK {
		t.Fatalf("reset status = %d, body=%s", recorder.Code, recorder.Body.String())
	}
	if _, err := controller.Service.Login(ctx, identityservice.LoginInput{Identifier: email, Password: newPassword}); err != nil {
		t.Fatalf("login with reset password: %v", err)
	}
	if recorder := identityAuthControllerRequest(t, dispatcher, http.MethodPost, "/auth/forgot",
		`{"email":"missing-forgot@example.com"}`, true); recorder.Code != http.StatusOK {
		t.Fatalf("forgot unknown email status = %d", recorder.Code)
	}
	if recorder := identityAuthControllerRequest(t, dispatcher, http.MethodPost, "/auth/reset",
		`{"token":"invalid-reset-token","password":"new valid password 456"}`, true); recorder.Code == http.StatusOK {
		t.Fatalf("invalid reset unexpectedly succeeded: %s", recorder.Body.String())
	}

	// Session reuses an existing CSRF cookie.
	request := httptest.NewRequest(http.MethodGet, "/auth/session", nil)
	request.AddCookie(&http.Cookie{Name: CSRFCookieName, Value: "existing-csrf"})
	sessionRecorder := httptest.NewRecorder()
	dispatcher.ServeHTTP(sessionRecorder, request)
	if sessionRecorder.Code != http.StatusOK {
		t.Fatalf("session status = %d, body=%s", sessionRecorder.Code, sessionRecorder.Body.String())
	}
	sessionPayload := identityControllerJSON(t, sessionRecorder)
	data, _ := sessionPayload["data"].(map[string]any)
	if data["csrf_token"] != "existing-csrf" {
		t.Fatalf("session csrf token = %+v", sessionPayload)
	}

	for _, path := range []string{
		"/auth/login", "/auth/logout", "/auth/register", "/auth/verify", "/auth/activate", "/auth/forgot", "/auth/reset",
	} {
		if recorder := identityAuthControllerRequest(t, dispatcher, http.MethodPost, path, `{}`, false); recorder.Code != http.StatusForbidden {
			t.Fatalf("%s without CSRF status = %d, body=%s", path, recorder.Code, recorder.Body.String())
		}
	}

	// Logout without a configured service still clears cookies.
	controller.Service = nil
	for _, path := range []string{
		"/auth/login", "/auth/register", "/auth/verify", "/auth/activate", "/auth/forgot", "/auth/reset",
	} {
		if recorder := identityAuthControllerRequest(t, dispatcher, http.MethodPost, path, `{}`, true); recorder.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s without service status = %d, body=%s", path, recorder.Code, recorder.Body.String())
		}
	}
	if recorder := identityAuthControllerRequest(t, dispatcher, http.MethodPost, "/auth/logout", "", true); recorder.Code != http.StatusOK {
		t.Fatalf("logout without service status = %d, body=%s", recorder.Code, recorder.Body.String())
	}
}

func TestIdentityAuthControllerFlowBranches(t *testing.T) {
	ctx := context.Background()
	controller, dispatcher := newIdentityAuthController(t, ctx)
	store := &identityFlowBranchStore{}
	flowService, err := oauthservice.NewFlowService(store)
	if err != nil {
		t.Fatalf("new flow service: %v", err)
	}
	controller.FlowService = flowService
	if recorder := identityAuthControllerRequest(t, dispatcher, http.MethodGet, "/auth/flow", "", false); recorder.Code != http.StatusBadRequest {
		t.Fatalf("missing flow request status = %d", recorder.Code)
	}
	if recorder := identityAuthControllerRequest(t, dispatcher, http.MethodGet, "/auth/flow?request_id=not-a-uuid", "", false); recorder.Code != http.StatusNotFound {
		t.Fatalf("invalid flow request status = %d", recorder.Code)
	}
	store.err = errors.New("flow lookup failed")
	if recorder := identityAuthControllerRequest(t, dispatcher, http.MethodGet, "/auth/flow?request_id="+ids.MustNew(), "", false); recorder.Code != http.StatusInternalServerError {
		t.Fatalf("flow lookup error status = %d, body=%s", recorder.Code, recorder.Body.String())
	}
	requestID := ids.MustNew()
	store.record = oauthservice.FlowRecord{
		RequestID: requestID, AppID: ids.MustNew(), AppSlug: "flow-app", AppName: "Flow App",
		BrandingRaw: []byte(`{"display_name":"Flow App","logo_url":"https://flow.example.com/logo.png","hidden":"drop"}`),
		Scopes:      []string{"openid", "profile"}, ExpiresAt: time.Now().UTC().Add(time.Hour),
	}
	store.err = nil
	recorder := identityAuthControllerRequest(t, dispatcher, http.MethodGet, "/auth/flow?request_id="+requestID, "", false)
	if recorder.Code != http.StatusOK {
		t.Fatalf("flow status = %d, body=%s", recorder.Code, recorder.Body.String())
	}
	payload := identityControllerJSON(t, recorder)
	data, _ := payload["data"].(map[string]any)
	if data["request_id"] != requestID || data["logged_in"] != false {
		t.Fatalf("flow payload = %+v", payload)
	}
	user, err := controller.Service.BootstrapActiveUser(ctx, "flow-session-"+ids.MustNew()+"@example.com", "Flow User", "valid password 123")
	if err != nil {
		t.Fatalf("bootstrap flow user: %v", err)
	}
	login, err := controller.Service.Login(ctx, identityservice.LoginInput{
		Identifier: user.Email(), Password: "valid password 123",
	})
	if err != nil {
		t.Fatalf("login for flow session: %v", err)
	}
	recorder = identityAuthControllerRequest(t, dispatcher, http.MethodGet, "/auth/flow?request_id="+requestID, "", false,
		&http.Cookie{Name: SessionCookieName, Value: login.SessionToken})
	if recorder.Code != http.StatusOK {
		t.Fatalf("logged-in flow status = %d, body=%s", recorder.Code, recorder.Body.String())
	}
	payload = identityControllerJSON(t, recorder)
	data, _ = payload["data"].(map[string]any)
	if data["logged_in"] != true {
		t.Fatalf("logged-in flow payload = %+v", payload)
	}
}
