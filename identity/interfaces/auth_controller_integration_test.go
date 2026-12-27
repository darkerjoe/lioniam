// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Identity auth controller integration coverage tests
// +----------------------------------------------------------------------
package interfaces

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/darkerjoe/liongo/mvc"
	auditinfra "github.com/darkerjoe/lioniam/audit/infra"
	identityinfra "github.com/darkerjoe/lioniam/identity/infra"
	identityservice "github.com/darkerjoe/lioniam/identity/service"
	"github.com/darkerjoe/lioniam/platform/database"
	"github.com/darkerjoe/lioniam/platform/ids"
)

const authControllerPassword = "correct horse battery staple"

var authControllerTokenPattern = regexp.MustCompile(`token=([A-Za-z0-9_\-]+)`)

func newIdentityAuthController(t *testing.T, ctx context.Context) (*AuthController, *mvc.Dispatcher) {
	t.Helper()
	dsn := os.Getenv("LIONIAM_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("LIONIAM_TEST_DB_DSN is not set")
	}
	pool, err := database.Open(ctx, dsn, database.Options{ConnectTimeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	t.Cleanup(pool.Close)
	service, err := identityservice.New(identityservice.Options{
		Users:         identityinfra.NewUserStore(pool),
		Credentials:   identityinfra.NewCredentialStore(pool),
		Sessions:      identityinfra.NewSessionStore(pool),
		Tokens:        identityinfra.NewTokenStore(pool),
		Registrations: identityinfra.NewRegistrationStore(pool),
		Tx:            database.NewTxManager(pool),
		Outbox:        auditinfra.NewOutboxStore(pool),
		Audit:         auditinfra.NewAuditStore(pool),
		AuthUIBaseURL: "https://auth.example.com",
	})
	if err != nil {
		t.Fatalf("new identity service: %v", err)
	}
	controller := &AuthController{Service: service}
	dispatcher := mvc.New(mvc.Options{})
	dispatcher.Controller("auth", controller)
	for _, route := range []mvc.Route{
		{Name: "auth.session", Methods: []string{http.MethodGet}, Path: "/auth/session", Controller: "auth", Action: "session"},
		{Name: "auth.flow", Methods: []string{http.MethodGet}, Path: "/auth/flow", Controller: "auth", Action: "flow"},
		{Name: "auth.login", Methods: []string{http.MethodPost}, Path: "/auth/login", Controller: "auth", Action: "login"},
		{Name: "auth.logout", Methods: []string{http.MethodPost}, Path: "/auth/logout", Controller: "auth", Action: "logout"},
		{Name: "auth.register", Methods: []string{http.MethodPost}, Path: "/auth/register", Controller: "auth", Action: "register"},
		{Name: "auth.verify", Methods: []string{http.MethodPost}, Path: "/auth/verify", Controller: "auth", Action: "verify"},
		{Name: "auth.activate", Methods: []string{http.MethodPost}, Path: "/auth/activate", Controller: "auth", Action: "activate"},
		{Name: "auth.forgot", Methods: []string{http.MethodPost}, Path: "/auth/forgot", Controller: "auth", Action: "forgot"},
		{Name: "auth.reset", Methods: []string{http.MethodPost}, Path: "/auth/reset", Controller: "auth", Action: "reset"},
	} {
		dispatcher.Route(route)
	}
	return controller, dispatcher
}

func identityAuthControllerRequest(t *testing.T, dispatcher *mvc.Dispatcher, method, path, body string, csrf bool, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequest(method, path, strings.NewReader(body))
	if body != "" {
		request.Header.Set("Content-Type", "application/json")
	}
	if csrf {
		request.AddCookie(&http.Cookie{Name: CSRFCookieName, Value: "controller-csrf"})
		request.Header.Set(CSRFHeaderName, "controller-csrf")
	}
	for _, cookie := range cookies {
		request.AddCookie(cookie)
	}
	recorder := httptest.NewRecorder()
	dispatcher.ServeHTTP(recorder, request)
	return recorder
}

func identityControllerEmailToken(t *testing.T, ctx context.Context, dsn, aggregateID string) string {
	t.Helper()
	pool, err := database.Open(ctx, dsn, database.Options{ConnectTimeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	defer pool.Close()
	var payload []byte
	if err := pool.QueryRow(ctx, `SELECT payload FROM outbox_events
		WHERE event_type = 'email.send' AND aggregate_id = $1
		ORDER BY sequence DESC LIMIT 1`, aggregateID).Scan(&payload); err != nil {
		t.Fatalf("read email outbox event: %v", err)
	}
	var email struct {
		Text string `json:"text"`
	}
	if err := json.Unmarshal(payload, &email); err != nil {
		t.Fatalf("decode email payload: %v", err)
	}
	match := authControllerTokenPattern.FindStringSubmatch(email.Text)
	if len(match) != 2 {
		t.Fatalf("email text has no token: %q", email.Text)
	}
	decoded, err := url.QueryUnescape(match[1])
	if err != nil {
		t.Fatalf("unescape token: %v", err)
	}
	return decoded
}

func identityControllerJSON(t *testing.T, recorder *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode controller response %q: %v", recorder.Body.String(), err)
	}
	return body
}

func TestIdentityAuthControllerRegisterVerifyActivateLoginLogout(t *testing.T) {
	ctx := context.Background()
	dsn := os.Getenv("LIONIAM_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("LIONIAM_TEST_DB_DSN is not set")
	}
	serviceController, dispatcher := newIdentityAuthController(t, ctx)
	service := serviceController.Service
	email := "controller-" + ids.MustNew() + "@example.com"

	// CSRF is required for state-changing controller actions.
	if recorder := identityAuthControllerRequest(t, dispatcher, http.MethodPost, "/auth/login",
		`{"identifier":"x@example.com","password":"bad"}`, false); recorder.Code != http.StatusForbidden {
		t.Fatalf("login without CSRF status = %d, want 403", recorder.Code)
	}
	if recorder := identityAuthControllerRequest(t, dispatcher, http.MethodPost, "/auth/register",
		fmt.Sprintf(`{"email":%q,"display_name":"Controller User"}`, email), false); recorder.Code != http.StatusForbidden {
		t.Fatalf("register without CSRF status = %d, want 403", recorder.Code)
	}

	// Session works without a login and returns a CSRF cookie.
	recorder := identityAuthControllerRequest(t, dispatcher, http.MethodGet, "/auth/session", "", false)
	if recorder.Code != http.StatusOK {
		t.Fatalf("session status = %d, body=%s", recorder.Code, recorder.Body.String())
	}
	sessionPayload := identityControllerJSON(t, recorder)
	data, _ := sessionPayload["data"].(map[string]any)
	if data["authenticated"] != false || data["csrf_token"] == "" {
		t.Fatalf("anonymous session payload = %+v", sessionPayload)
	}

	// Register creates a pending email-verification registration and emails a token.
	recorder = identityAuthControllerRequest(t, dispatcher, http.MethodPost, "/auth/register",
		fmt.Sprintf(`{"email":%q,"display_name":"Controller User"}`, email), true)
	if recorder.Code != http.StatusOK {
		t.Fatalf("register status = %d, body=%s", recorder.Code, recorder.Body.String())
	}
	registerPayload := identityControllerJSON(t, recorder)
	registerData, _ := registerPayload["data"].(map[string]any)
	requestID, _ := registerData["request_id"].(string)
	if requestID == "" {
		t.Fatalf("register payload = %+v", registerPayload)
	}
	verifyToken := identityControllerEmailToken(t, ctx, dsn, requestID)
	recorder = identityAuthControllerRequest(t, dispatcher, http.MethodPost, "/auth/verify",
		fmt.Sprintf(`{"token":%q}`, verifyToken), true)
	if recorder.Code != http.StatusOK {
		t.Fatalf("verify status = %d, body=%s", recorder.Code, recorder.Body.String())
	}

	// A different active user performs the platform review and issues the activation token.
	reviewer, err := service.BootstrapActiveUser(ctx, "controller-reviewer-"+ids.MustNew()+"@example.com",
		"Controller Reviewer", authControllerPassword)
	if err != nil {
		t.Fatalf("bootstrap reviewer: %v", err)
	}
	if _, err := service.ApproveRegistration(ctx, identityservice.ApproveRegistrationInput{
		RequestID: requestID, ReviewerUserID: reviewer.ID(),
	}); err != nil {
		t.Fatalf("approve registration: %v", err)
	}
	activationToken := identityControllerEmailToken(t, ctx, dsn, requestID)
	recorder = identityAuthControllerRequest(t, dispatcher, http.MethodPost, "/auth/activate",
		fmt.Sprintf(`{"token":%q,"password":%q}`, activationToken, authControllerPassword), true)
	if recorder.Code != http.StatusOK {
		t.Fatalf("activate status = %d, body=%s", recorder.Code, recorder.Body.String())
	}

	// Wrong credentials are rejected by the login controller.
	recorder = identityAuthControllerRequest(t, dispatcher, http.MethodPost, "/auth/login",
		fmt.Sprintf(`{"identifier":%q,"password":"wrong password"}`, email), true)
	if recorder.Code == http.StatusOK {
		t.Fatalf("wrong password login unexpectedly succeeded: %s", recorder.Body.String())
	}
	recorder = identityAuthControllerRequest(t, dispatcher, http.MethodPost, "/auth/login",
		fmt.Sprintf(`{"identifier":%q,"password":%q}`, email, authControllerPassword), true)
	if recorder.Code != http.StatusOK {
		t.Fatalf("login status = %d, body=%s", recorder.Code, recorder.Body.String())
	}
	var sessionCookie *http.Cookie
	for _, cookie := range recorder.Result().Cookies() {
		if cookie.Name == SessionCookieName {
			sessionCookie = cookie
		}
	}
	if sessionCookie == nil || sessionCookie.Value == "" {
		t.Fatalf("login did not set session cookie: %+v", recorder.Result().Cookies())
	}

	recorder = identityAuthControllerRequest(t, dispatcher, http.MethodGet, "/auth/session", "", false, sessionCookie)
	sessionPayload = identityControllerJSON(t, recorder)
	data, _ = sessionPayload["data"].(map[string]any)
	if data["authenticated"] != true || data["user"] == nil {
		t.Fatalf("authenticated session payload = %+v", sessionPayload)
	}

	recorder = identityAuthControllerRequest(t, dispatcher, http.MethodPost, "/auth/logout", "", true, sessionCookie)
	if recorder.Code != http.StatusOK {
		t.Fatalf("logout status = %d, body=%s", recorder.Code, recorder.Body.String())
	}
	recorder = identityAuthControllerRequest(t, dispatcher, http.MethodGet, "/auth/session", "", false, sessionCookie)
	sessionPayload = identityControllerJSON(t, recorder)
	data, _ = sessionPayload["data"].(map[string]any)
	if data["authenticated"] != false {
		t.Fatalf("session after logout = %+v", sessionPayload)
	}

	// The flow controller reports unavailable flow support before touching a request id.
	recorder = identityAuthControllerRequest(t, dispatcher, http.MethodGet, "/auth/flow?request_id="+ids.MustNew(), "", false)
	if recorder.Code == http.StatusOK {
		t.Fatalf("flow without flow service unexpectedly succeeded: %s", recorder.Body.String())
	}
}
