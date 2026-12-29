// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: identity/interfaces driver-based auth controller tests
// +----------------------------------------------------------------------
package interfaces

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/darkerjoe/liongo/mvc"
	"github.com/darkerjoe/lioniam/identity/domain"
	identityservice "github.com/darkerjoe/lioniam/identity/service"
	oauthservice "github.com/darkerjoe/lioniam/oauth/service"
	"github.com/darkerjoe/lioniam/platform/ids"
)

type fakeAuthenticationService struct {
	user        domain.User
	loginResult identityservice.LoginResult
	startSMS    identityservice.SMSStartResult
	startWechat identityservice.WeChatStartResult
	startErr    error
	loginErr    error
	wechatErr   error
}

func (f *fakeAuthenticationService) ListMethods(context.Context, string) ([]string, error) {
	return []string{"password", "sms", "wechat"}, nil
}
func (f *fakeAuthenticationService) StartSMS(context.Context, identityservice.SMSStartInput) (identityservice.SMSStartResult, error) {
	return f.startSMS, f.startErr
}
func (f *fakeAuthenticationService) LoginSMS(context.Context, identityservice.SMSLoginInput) (identityservice.LoginResult, error) {
	return f.loginResult, f.loginErr
}
func (f *fakeAuthenticationService) StartWeChatLogin(context.Context, identityservice.WeChatStartInput) (identityservice.WeChatStartResult, error) {
	return f.startWechat, f.startErr
}
func (f *fakeAuthenticationService) CompleteWeChatLogin(context.Context, identityservice.WeChatLoginInput) (identityservice.LoginResult, error) {
	return f.loginResult, f.wechatErr
}
func (f *fakeAuthenticationService) CompleteEnrollmentHandoff(context.Context, identityservice.EnrollmentHandoffInput) (identityservice.LoginResult, error) {
	return f.loginResult, f.loginErr
}

func newAuthnControllerTest(t *testing.T) (*AuthController, *fakeAuthenticationService, *mvc.Dispatcher) {
	t.Helper()
	now := time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC)
	user, err := domain.NewUser(domain.NewUserParams{
		ID: ids.MustNew(), Email: "new-auth@example.com", DisplayName: "New Auth",
		Status: domain.UserActive, CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	fake := &fakeAuthenticationService{
		user:        user,
		loginResult: identityservice.LoginResult{User: user, SessionToken: "session-token", RequestID: "flow-1", ApplicationID: "app-1"},
		startSMS:    identityservice.SMSStartResult{ChallengeID: "challenge-1", ExpiresAt: now.Add(time.Minute)},
		startWechat: identityservice.WeChatStartResult{AuthorizationURL: "https://wechat.example/authorize", ChallengeID: "wx-1", ExpiresAt: now.Add(time.Minute)},
	}
	flowID := ids.MustNew()
	flowService, err := oauthservice.NewFlowService(&identityFlowBranchStore{record: oauthservice.FlowRecord{
		RequestID: flowID, AppID: "app-1", AppSlug: "app", AppName: "App", Scopes: []string{"openid"},
		ExpiresAt: now.Add(time.Hour),
	}})
	if err != nil {
		t.Fatal(err)
	}
	controller := &AuthController{Authentication: fake, FlowService: flowService, PublicURL: "https://iam.example", CookieSecure: true}
	dispatcher := mvc.New(mvc.Options{})
	dispatcher.Controller("auth", controller)
	for _, route := range []mvc.Route{
		{Name: "auth.methods", Methods: []string{http.MethodGet}, Path: "/v1/auth/methods", Controller: "auth", Action: "methods"},
		{Name: "auth.sms.start", Methods: []string{http.MethodPost}, Path: "/v1/auth/sms/start", Controller: "auth", Action: "startsms"},
		{Name: "auth.sms.login", Methods: []string{http.MethodPost}, Path: "/v1/auth/sms/login", Controller: "auth", Action: "loginsms"},
		{Name: "auth.wechat.start", Methods: []string{http.MethodGet}, Path: "/v1/auth/wechat/start", Controller: "auth", Action: "startwechat"},
		{Name: "auth.wechat.callback", Methods: []string{http.MethodGet}, Path: "/v1/auth/wechat/callback", Controller: "auth", Action: "wechatcallback"},
		{Name: "auth.handoff", Methods: []string{http.MethodGet}, Path: "/v1/auth/handoff", Controller: "auth", Action: "handoff"},
	} {
		dispatcher.Route(route)
	}
	return controller, fake, dispatcher
}

func TestAuthnControllerMethodsAndWeChat(t *testing.T) {
	_, _, dispatcher := newAuthnControllerTest(t)
	requestID := ids.MustNew()
	recorder := identityAuthControllerRequest(t, dispatcher, http.MethodGet, "/v1/auth/methods?request_id="+requestID, "", false)
	if recorder.Code != http.StatusOK {
		t.Fatalf("methods status = %d body=%s", recorder.Code, recorder.Body.String())
	}
	payload := identityControllerJSON(t, recorder)
	data, _ := payload["data"].(map[string]any)
	if data["request_id"] != requestID {
		t.Fatalf("methods payload = %+v", payload)
	}

	recorder = identityAuthControllerRequest(t, dispatcher, http.MethodPost, "/v1/auth/sms/start",
		`{"phone":"+8613800138000","request_id":"`+requestID+`"}`, true)
	if recorder.Code != http.StatusOK {
		t.Fatalf("sms start status = %d body=%s", recorder.Code, recorder.Body.String())
	}
	recorder = identityAuthControllerRequest(t, dispatcher, http.MethodPost, "/v1/auth/sms/start",
		`{"phone":"+8613800138000"}`, false)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("sms start without csrf status = %d", recorder.Code)
	}
	recorder = identityAuthControllerRequest(t, dispatcher, http.MethodPost, "/v1/auth/sms/login",
		`{"challenge_id":"challenge-1","code":"123456"}`, true)
	if recorder.Code != http.StatusOK {
		t.Fatalf("sms login status = %d body=%s", recorder.Code, recorder.Body.String())
	}
	if cookie := recorder.Result().Cookies(); len(cookie) == 0 || cookie[0].Name != SessionCookieName {
		t.Fatalf("sms login cookies = %+v", cookie)
	}

	recorder = identityAuthControllerRequest(t, dispatcher, http.MethodGet, "/v1/auth/wechat/start?request_id="+requestID, "", false)
	if recorder.Code != http.StatusOK {
		t.Fatalf("wechat start status = %d body=%s", recorder.Code, recorder.Body.String())
	}
	recorder = identityAuthControllerRequest(t, dispatcher, http.MethodGet, "/v1/auth/wechat/callback?state=state&code=code", "", false)
	if recorder.Code != http.StatusFound || recorder.Header().Get("Location") != "/oauth2/authorize?request_id=flow-1" {
		t.Fatalf("wechat callback status=%d location=%q body=%s", recorder.Code, recorder.Header().Get("Location"), recorder.Body.String())
	}
	recorder = identityAuthControllerRequest(t, dispatcher, http.MethodGet, "/v1/auth/handoff?ticket=ticket&request_id=flow-1", "", false)
	if recorder.Code != http.StatusFound || recorder.Header().Get("Location") != "/oauth2/authorize?request_id=flow-1" {
		t.Fatalf("handoff status=%d location=%q body=%s", recorder.Code, recorder.Header().Get("Location"), recorder.Body.String())
	}
}

func TestAuthnControllerFailureBranches(t *testing.T) {
	controller, fake, dispatcher := newAuthnControllerTest(t)
	requestID := ids.MustNew()
	fake.startErr = domain.ErrUnavailable("provider down")
	recorder := identityAuthControllerRequest(t, dispatcher, http.MethodPost, "/v1/auth/sms/start",
		`{"phone":"+8613800138000","request_id":"`+requestID+`"}`, true)
	if recorder.Code != http.StatusServiceUnavailable {
		t.Fatalf("sms provider error status = %d", recorder.Code)
	}
	recorder = identityAuthControllerRequest(t, dispatcher, http.MethodGet, "/v1/auth/wechat/start", "", false)
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("wechat start without request_id status = %d", recorder.Code)
	}
	controller.PublicURL = ""
	recorder = identityAuthControllerRequest(t, dispatcher, http.MethodGet, "/v1/auth/wechat/start?request_id="+requestID, "", false)
	if recorder.Code != http.StatusServiceUnavailable {
		t.Fatalf("wechat start without public url status = %d", recorder.Code)
	}
	fake.wechatErr = domain.ErrInvalidCredentials()
	recorder = identityAuthControllerRequest(t, dispatcher, http.MethodGet, "/v1/auth/wechat/callback?state=bad&code=code", "", false)
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("wechat callback error status = %d", recorder.Code)
	}
	fake.loginErr = domain.ErrInvalidCredentials()
	recorder = identityAuthControllerRequest(t, dispatcher, http.MethodPost, "/v1/auth/sms/login", `{"challenge_id":"bad","code":"bad"}`, true)
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("sms login error status = %d", recorder.Code)
	}
	recorder = identityAuthControllerRequest(t, dispatcher, http.MethodGet, "/v1/auth/handoff?ticket=bad", "", false)
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("handoff error status = %d", recorder.Code)
	}
	controller.Authentication = nil
	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/v1/auth/methods", ""},
		{http.MethodPost, "/v1/auth/sms/start", "{}"},
		{http.MethodPost, "/v1/auth/sms/login", "{}"},
		{http.MethodGet, "/v1/auth/wechat/start", ""},
		{http.MethodGet, "/v1/auth/wechat/callback?state=x&code=y", ""},
		{http.MethodGet, "/v1/auth/handoff?ticket=x", ""},
	} {
		recorder = identityAuthControllerRequest(t, dispatcher, tc.method, tc.path, tc.body, false)
		if recorder.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s without service status = %d", tc.path, recorder.Code)
		}
	}
}
