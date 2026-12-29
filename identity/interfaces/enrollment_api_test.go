// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: identity/interfaces Enrollment API tests
// +----------------------------------------------------------------------
package interfaces

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/darkerjoe/liongo/core"
	"github.com/darkerjoe/lioniam/identity/domain"
	identityservice "github.com/darkerjoe/lioniam/identity/service"
	oauthservice "github.com/darkerjoe/lioniam/oauth/service"
)

type fakeEnrollmentService struct {
	result identityservice.EnrollmentResult
	err    error
}

func (f *fakeEnrollmentService) EnrollPassword(context.Context, identityservice.EnrollmentPasswordInput) (identityservice.EnrollmentResult, error) {
	return f.result, f.err
}
func (f *fakeEnrollmentService) EnrollWeChat(context.Context, identityservice.EnrollmentWeChatInput) (identityservice.EnrollmentResult, error) {
	return f.result, f.err
}
func (f *fakeEnrollmentService) StartEnrollmentSMS(context.Context, identityservice.SMSStartInput) (identityservice.SMSStartResult, error) {
	return identityservice.SMSStartResult{ChallengeID: "challenge", ExpiresAt: time.Now().Add(time.Minute)}, f.err
}
func (f *fakeEnrollmentService) CompleteEnrollmentSMS(context.Context, identityservice.EnrollmentSMSCompleteInput) (identityservice.EnrollmentResult, error) {
	return f.result, f.err
}

type fakeEnrollmentCodes struct {
	result oauthservice.EnrollmentCodeResult
	err    error
}

func (f *fakeEnrollmentCodes) IssueEnrollmentCode(context.Context, oauthservice.EnrollmentCodeInput) (oauthservice.EnrollmentCodeResult, error) {
	return f.result, f.err
}

func enrollmentTestAPI(token oauthservice.AccessToken, service *fakeEnrollmentService) *EnrollmentAPI {
	return &EnrollmentAPI{
		Authentication: service,
		Tokens:         identityInterfaceTokens{token: token},
	}
}

func TestEnrollmentAPICreate(t *testing.T) {
	now := time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC)
	user, err := domain.NewUser(domain.NewUserParams{
		ID: "019b0000-0000-7000-8000-000000010001", DisplayName: "Enroll", Status: domain.UserActive,
		CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	service := &fakeEnrollmentService{result: identityservice.EnrollmentResult{
		User: user, Authenticator: domain.Authenticator{ID: "019b0000-0000-7000-8000-000000010002"},
		LoginTicket: "ticket", LoginTicketExp: now.Add(time.Minute),
	}}
	api := enrollmentTestAPI(oauthservice.AccessToken{
		SubjectID: "019b0000-0000-7000-8000-000000010003", ClientID: "019b0000-0000-7000-8000-000000010003",
		SubjectType: "service", Scope: "iam.enroll",
	}, service)
	reply, err := api.Create(context.Background(), identityInterfaceInvocation(http.MethodPost,
		"/v1/identity/enrollments", `{"method":"password","identifier":"enroll@example.com","password":"valid password 123","display_name":"Enroll"}`,
		nil, "token"))
	if status := identityInterfaceStatus(t, reply, err); status != http.StatusOK {
		t.Fatalf("status = %d", status)
	}
	reply, err = api.Create(context.Background(), identityInterfaceInvocation(http.MethodPost,
		"/v1/identity/enrollments", `{"method":"wechat","provider":"wechat-web","code":"code","display_name":"Enroll"}`,
		nil, "token"))
	if status := identityInterfaceStatus(t, reply, err); status != http.StatusOK {
		t.Fatalf("wechat status = %d", status)
	}
	api.Codes = &fakeEnrollmentCodes{result: oauthservice.EnrollmentCodeResult{
		Code: "authorization-code", RedirectURI: "https://app.example/callback",
		Scope: "openid profile", ExpiresAt: now.Add(time.Minute),
	}}
	reply, err = api.Create(context.Background(), identityInterfaceInvocation(http.MethodPost,
		"/v1/identity/enrollments", `{"method":"password","identifier":"native@example.com","password":"valid password 123","display_name":"Native","redirect_uri":"https://app.example/callback","scope":"openid profile","code_challenge":"challenge","code_challenge_method":"S256"}`,
		nil, "token"))
	if status := identityInterfaceStatus(t, reply, err); status != http.StatusOK {
		t.Fatalf("authorization code status = %d", status)
	}
	api.Codes = nil
	reply, err = api.Create(context.Background(), identityInterfaceInvocation(http.MethodPost,
		"/v1/identity/enrollments", `{"method":"password","identifier":"native2@example.com","password":"valid password 123","display_name":"Native","redirect_uri":"https://app.example/callback","code_challenge":"challenge","code_challenge_method":"S256"}`,
		nil, "token"))
	if status := identityInterfaceStatus(t, reply, err); status != http.StatusServiceUnavailable {
		t.Fatalf("missing code issuer status = %d", status)
	}
	api.Codes = &fakeEnrollmentCodes{err: &oauthservice.OAuthError{Code: "invalid_request", Description: "bad", Status: http.StatusBadRequest}}
	reply, err = api.Create(context.Background(), identityInterfaceInvocation(http.MethodPost,
		"/v1/identity/enrollments", `{"method":"password","identifier":"native3@example.com","password":"valid password 123","display_name":"Native","redirect_uri":"https://app.example/callback","code_challenge":"challenge","code_challenge_method":"S256"}`,
		nil, "token"))
	if status := identityInterfaceStatus(t, reply, err); status != http.StatusBadRequest {
		t.Fatalf("code issuer error status = %d", status)
	}
	api.Codes = &fakeEnrollmentCodes{err: errors.New("issuer failed")}
	reply, err = api.Create(context.Background(), identityInterfaceInvocation(http.MethodPost,
		"/v1/identity/enrollments", `{"method":"password","identifier":"native4@example.com","password":"valid password 123","display_name":"Native","redirect_uri":"https://app.example/callback","code_challenge":"challenge","code_challenge_method":"S256"}`,
		nil, "token"))
	if status := identityInterfaceStatus(t, reply, err); status != http.StatusBadRequest {
		t.Fatalf("generic issuer error status = %d", status)
	}
}

func TestEnrollmentAPISMS(t *testing.T) {
	service := &fakeEnrollmentService{}
	token := oauthservice.AccessToken{
		SubjectID: "019b0000-0000-7000-8000-000000010003", ClientID: "019b0000-0000-7000-8000-000000010003",
		SubjectType: "service", Scope: "iam.enroll",
	}
	api := enrollmentTestAPI(token, service)
	reply, err := api.SMSStart(context.Background(), identityInterfaceInvocation(http.MethodPost,
		"/v1/identity/enrollments/sms/start", `{"phone":"+8613800138000"}`, nil, "token"))
	if status := identityInterfaceStatus(t, reply, err); status != http.StatusOK {
		t.Fatalf("sms start status = %d", status)
	}
	reply, err = api.SMSComplete(context.Background(), identityInterfaceInvocation(http.MethodPost,
		"/v1/identity/enrollments/sms/complete", `{"challenge_id":"challenge","code":"123456","display_name":"User"}`, nil, "token"))
	if status := identityInterfaceStatus(t, reply, err); status != http.StatusOK {
		t.Fatalf("sms complete status = %d", status)
	}
}

func TestEnrollmentAPIRejectsWrongServiceToken(t *testing.T) {
	service := &fakeEnrollmentService{}
	api := enrollmentTestAPI(oauthservice.AccessToken{
		SubjectID: "019b0000-0000-7000-8000-000000010003", ClientID: "019b0000-0000-7000-8000-000000010003",
		SubjectType: "user", Scope: "iam.enroll",
	}, service)
	reply, err := api.Create(context.Background(), identityInterfaceInvocation(http.MethodPost,
		"/v1/identity/enrollments", `{"method":"password"}`, nil, "token"))
	if status := identityInterfaceStatus(t, reply, err); status != http.StatusForbidden {
		t.Fatalf("status = %d", status)
	}
	api = enrollmentTestAPI(oauthservice.AccessToken{
		SubjectID: "019b0000-0000-7000-8000-000000010003", ClientID: "019b0000-0000-7000-8000-000000010003",
		SubjectType: "service", Scope: "iam.runtime",
	}, service)
	reply, err = api.Create(context.Background(), identityInterfaceInvocation(http.MethodPost,
		"/v1/identity/enrollments", `{"method":"password"}`, nil, "token"))
	if status := identityInterfaceStatus(t, reply, err); status != http.StatusForbidden {
		t.Fatalf("scope status = %d", status)
	}
	api = enrollmentTestAPI(identityInterfaceAdminToken(), service)
	reply, err = api.Create(context.Background(), identityInterfaceInvocation(http.MethodPost,
		"/v1/identity/enrollments", `{"method":"unknown"}`, nil, "token"))
	if status := identityInterfaceStatus(t, reply, err); status != http.StatusForbidden {
		t.Fatalf("wrong subject status = %d", status)
	}
	serviceToken := oauthservice.AccessToken{
		SubjectID: "019b0000-0000-7000-8000-000000010003", ClientID: "019b0000-0000-7000-8000-000000010003",
		SubjectType: "service", Scope: "iam.runtime",
	}
	for _, call := range []func() (core.Reply, error){
		func() (core.Reply, error) {
			return enrollmentTestAPI(serviceToken, service).SMSStart(context.Background(), identityInterfaceInvocation(http.MethodPost,
				"/v1/identity/enrollments/sms/start", `{"phone":"1"}`, nil, "token"))
		},
		func() (core.Reply, error) {
			return enrollmentTestAPI(serviceToken, service).SMSComplete(context.Background(), identityInterfaceInvocation(http.MethodPost,
				"/v1/identity/enrollments/sms/complete", `{"challenge_id":"x","code":"y","display_name":"z"}`, nil, "token"))
		},
	} {
		reply, err = call()
		if status := identityInterfaceStatus(t, reply, err); status != http.StatusForbidden {
			t.Fatalf("sms scope status = %d", status)
		}
	}
	reply, err = (&EnrollmentAPI{}).Create(context.Background(), identityInterfaceInvocation(http.MethodPost,
		"/v1/identity/enrollments", "", nil, ""))
	if status := identityInterfaceStatus(t, reply, err); status != http.StatusServiceUnavailable {
		t.Fatalf("unavailable status = %d", status)
	}
	reply, err = (&EnrollmentAPI{}).SMSStart(context.Background(), identityInterfaceInvocation(http.MethodGet,
		"/v1/identity/enrollments/sms/start", "", nil, ""))
	if status := identityInterfaceStatus(t, reply, err); status != http.StatusServiceUnavailable {
		t.Fatalf("sms unavailable status = %d", status)
	}
}
