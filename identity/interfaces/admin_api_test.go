// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Identity admin API handler tests
// +----------------------------------------------------------------------
package interfaces

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/darkerjoe/liongo/core"
	identitydomain "github.com/darkerjoe/lioniam/identity/domain"
	identityservice "github.com/darkerjoe/lioniam/identity/service"
	oauthservice "github.com/darkerjoe/lioniam/oauth/service"
)

const (
	identityInterfaceUserID    = "019b0000-0000-7000-8000-000000003001"
	identityInterfaceTenantID  = "019b0000-0000-7000-8000-000000003002"
	identityInterfaceRequestID = "019b0000-0000-7000-8000-000000003003"
)

var identityInterfaceNow = time.Now().UTC().Truncate(time.Second)

type identityInterfaceTokens struct {
	token oauthservice.AccessToken
	err   error
}

func (t identityInterfaceTokens) VerifyAccessToken(context.Context, string) (oauthservice.AccessToken, error) {
	return t.token, t.err
}

type identityInterfacePermission struct {
	platformErr error
	tenantErr   error
	tenants     []string
}

func (p *identityInterfacePermission) CheckPlatformAdmin(context.Context, string) error {
	return p.platformErr
}

func (p *identityInterfacePermission) CheckTenantPermission(_ context.Context, _ string, tenantID, _ string) error {
	p.tenants = append(p.tenants, tenantID)
	return p.tenantErr
}

type identityInterfaceCall func(*API, context.Context, core.Invocation) (core.Reply, error)

func identityInterfaceHandlers() []struct {
	name string
	call identityInterfaceCall
} {
	return []struct {
		name string
		call identityInterfaceCall
	}{
		{"AdminUsersCollection", (*API).AdminUsersCollection},
		{"AdminUserItem", (*API).AdminUserItem},
		{"AdminUserDisable", (*API).AdminUserDisable},
		{"AdminUserEnable", (*API).AdminUserEnable},
		{"AdminUserDelete", (*API).AdminUserDelete},
		{"AdminRegistrationRequests", (*API).AdminRegistrationRequests},
		{"AdminRegistrationRequestItem", (*API).AdminRegistrationRequestItem},
		{"AdminApproveRegistration", (*API).AdminApproveRegistration},
		{"AdminRejectRegistration", (*API).AdminRejectRegistration},
	}
}

func identityInterfaceInvocation(method, target, body string, params map[string]string, token string) core.Invocation {
	request := httptest.NewRequest(method, target, strings.NewReader(body))
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	return core.Invocation{Attributes: map[string]any{"api.request": request}, Payload: params}
}

func identityInterfaceAdminToken() oauthservice.AccessToken {
	return oauthservice.AccessToken{SubjectID: identityInterfaceUserID, SubjectType: "user", Scope: "iam.admin"}
}

func identityInterfaceAPI(token oauthservice.AccessToken, tokenErr error, authz *identityInterfacePermission) *API {
	return &API{
		Service: &identityservice.AuthService{},
		Tokens:  identityInterfaceTokens{token: token, err: tokenErr},
		Authz:   authz,
	}
}

func identityInterfaceStatus(t *testing.T, reply core.Reply, err error) int {
	t.Helper()
	if err != nil {
		t.Fatalf("handler error: %v", err)
	}
	status, ok := reply.Attributes["api.status"].(int)
	if !ok {
		t.Fatalf("reply has no api.status: %+v", reply)
	}
	return status
}

func TestIdentityInterfaceServiceUnavailable(t *testing.T) {
	for _, handler := range identityInterfaceHandlers() {
		t.Run(handler.name, func(t *testing.T) {
			reply, err := handler.call(&API{}, context.Background(), identityInterfaceInvocation(http.MethodGet, "/", "", nil, ""))
			if status := identityInterfaceStatus(t, reply, err); status != http.StatusServiceUnavailable {
				t.Fatalf("status = %d, want 503", status)
			}
		})
	}
}

func TestIdentityInterfaceRequiresHTTPRequest(t *testing.T) {
	api := identityInterfaceAPI(identityInterfaceAdminToken(), nil, &identityInterfacePermission{})
	for _, handler := range identityInterfaceHandlers() {
		t.Run(handler.name, func(t *testing.T) {
			reply, err := handler.call(api, context.Background(), core.Invocation{})
			if status := identityInterfaceStatus(t, reply, err); status != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400", status)
			}
		})
	}
}

func TestIdentityInterfaceRequiresAuthentication(t *testing.T) {
	api := identityInterfaceAPI(oauthservice.AccessToken{}, errors.New("invalid token"), &identityInterfacePermission{})
	for _, handler := range identityInterfaceHandlers() {
		t.Run(handler.name, func(t *testing.T) {
			reply, err := handler.call(api, context.Background(), identityInterfaceInvocation(http.MethodGet, "/", "", nil, "token"))
			if status := identityInterfaceStatus(t, reply, err); status != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", status)
			}
		})
	}
	// Valid token but missing admin scope.
	for _, token := range []oauthservice.AccessToken{
		{SubjectID: identityInterfaceUserID, SubjectType: "service", Scope: "iam.admin"},
		{SubjectID: identityInterfaceUserID, SubjectType: "user", Scope: "openid"},
	} {
		api := identityInterfaceAPI(token, nil, &identityInterfacePermission{})
		reply, err := api.AdminUsersCollection(context.Background(), identityInterfaceInvocation(http.MethodGet, "/", "", nil, "token"))
		if status := identityInterfaceStatus(t, reply, err); status != http.StatusForbidden {
			t.Fatalf("status = %d, want 403 for token %+v", status, token)
		}
	}
}

func TestIdentityInterfaceRequiresPlatformOrTenantReviewer(t *testing.T) {
	authz := &identityInterfacePermission{platformErr: errors.New("not admin")}
	api := identityInterfaceAPI(identityInterfaceAdminToken(), nil, authz)
	for _, name := range []string{
		"AdminUsersCollection", "AdminUserItem", "AdminUserDisable", "AdminUserEnable",
		"AdminUserDelete", "AdminRegistrationRequests",
	} {
		for _, handler := range identityInterfaceHandlers() {
			if handler.name != name {
				continue
			}
			t.Run(name, func(t *testing.T) {
				reply, err := handler.call(api, context.Background(), identityInterfaceInvocation(http.MethodGet, "/", "", nil, "token"))
				if status := identityInterfaceStatus(t, reply, err); status != http.StatusForbidden {
					t.Fatalf("status = %d, want 403", status)
				}
			})
		}
	}
}

func TestIdentityInterfaceValidationPaths(t *testing.T) {
	api := identityInterfaceAPI(identityInterfaceAdminToken(), nil, &identityInterfacePermission{})
	params := map[string]string{"user_id": "not-a-uuid", "request_id": "not-a-uuid"}
	tests := []struct {
		name   string
		call   identityInterfaceCall
		method string
		target string
		body   string
		params map[string]string
		want   int
	}{
		{"list users invalid status", (*API).AdminUsersCollection, http.MethodGet, "/?status=invalid", "", nil, http.StatusBadRequest},
		{"list users wrong method", (*API).AdminUsersCollection, http.MethodPost, "/", "", nil, http.StatusMethodNotAllowed},
		{"get user missing", (*API).AdminUserItem, http.MethodGet, "/", "", params, http.StatusNotFound},
		{"patch user invalid body", (*API).AdminUserItem, http.MethodPatch, "/", `{`, params, http.StatusBadRequest},
		{"list registrations invalid status", (*API).AdminRegistrationRequests, http.MethodGet, "/?status=invalid", "", nil, http.StatusBadRequest},
		{"list registrations invalid tenant", (*API).AdminRegistrationRequests, http.MethodGet, "/?tenant_id=not-a-uuid", "", nil, http.StatusBadRequest},
		{"list registrations wrong method", (*API).AdminRegistrationRequests, http.MethodPost, "/", "", nil, http.StatusMethodNotAllowed},
		{"get registration missing", (*API).AdminRegistrationRequestItem, http.MethodGet, "/", "", params, http.StatusNotFound},
		{"approve registration invalid body", (*API).AdminApproveRegistration, http.MethodPost, "/", `{`, params, http.StatusBadRequest},
		{"approve registration missing", (*API).AdminApproveRegistration, http.MethodPost, "/", `{}`, params, http.StatusNotFound},
		{"reject registration invalid body", (*API).AdminRejectRegistration, http.MethodPost, "/", `{`, params, http.StatusBadRequest},
		{"reject registration missing", (*API).AdminRejectRegistration, http.MethodPost, "/", `{"reason":"no"}`, params, http.StatusNotFound},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			reply, err := test.call(api, context.Background(), identityInterfaceInvocation(
				test.method, test.target, test.body, test.params, "token"))
			if status := identityInterfaceStatus(t, reply, err); status != test.want {
				t.Fatalf("status = %d, want %d: %+v", status, test.want, reply)
			}
		})
	}
}

func TestIdentityInterfaceRegistrationReviewAuthorization(t *testing.T) {
	authz := &identityInterfacePermission{}
	api := identityAPIWithAuthz(authz)
	if err := api.requireRegistrationReview(context.Background(), identityInterfaceUserID, nil, ""); err != nil {
		t.Fatalf("nil request review: %v", err)
	}
	if err := api.requireRegistrationReview(context.Background(), identityInterfaceUserID, &identitydomain.RegistrationRequest{}, ""); err != nil {
		t.Fatalf("request without tenant review: %v", err)
	}
	request := &identitydomain.RegistrationRequest{RequestedTenantID: identityInterfaceTenantID}
	if err := api.requireRegistrationReview(context.Background(), identityInterfaceUserID, request, ""); err != nil {
		t.Fatalf("tenant review: %v", err)
	}
	if len(authz.tenants) != 1 || authz.tenants[0] != identityInterfaceTenantID {
		t.Fatalf("checked tenants = %+v", authz.tenants)
	}
	otherTenant := "019b0000-0000-7000-8000-000000003099"
	if err := api.requireRegistrationReview(context.Background(), identityInterfaceUserID, request, otherTenant); err != nil {
		t.Fatalf("cross tenant review: %v", err)
	}
	if len(authz.tenants) != 3 || authz.tenants[1] != identityInterfaceTenantID || authz.tenants[2] != otherTenant {
		t.Fatalf("checked tenants = %+v", authz.tenants)
	}
	authz.tenantErr = errors.New("not allowed")
	if err := api.requireRegistrationReview(context.Background(), identityInterfaceUserID, request, ""); err == nil {
		t.Fatal("denied tenant review must fail")
	}
	authz.platformErr = errors.New("not admin")
	if err := api.requireRegistrationReview(context.Background(), identityInterfaceUserID, nil, ""); err == nil {
		t.Fatal("denied platform review must fail")
	}
}

func identityAPIWithAuthz(authz *identityInterfacePermission) *API {
	return &API{
		Service: &identityservice.AuthService{},
		Tokens:  identityInterfaceTokens{token: identityInterfaceAdminToken()},
		Authz:   authz,
	}
}

func TestIdentityInterfaceHelpers(t *testing.T) {
	if page, size, err := parsePagination(httptest.NewRequest(http.MethodGet, "/?page=2&size=10", nil)); err != nil || page != 2 || size != 10 {
		t.Fatalf("parsePagination = %d %d %v", page, size, err)
	}
	for _, raw := range []string{"/?page=0", "/?page=x", "/?size=0", "/?size=101", "/?size=x"} {
		if _, _, err := parsePagination(httptest.NewRequest(http.MethodGet, raw, nil)); err == nil {
			t.Fatalf("parsePagination(%s) should fail", raw)
		}
	}
	reply := pageReply([]string{"a"}, 2, 2, 5)
	envelope, ok := reply.Data.(core.Envelope)
	if !ok || envelope.Meta == nil || envelope.Meta.Pages != 3 {
		t.Fatalf("pageReply data = %+v", reply.Data)
	}
	var decoded struct {
		Email string `json:"email"`
	}
	if err := decodeRequiredJSON(httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"email":"a@b.c"}`)), &decoded); err != nil || decoded.Email != "a@b.c" {
		t.Fatalf("decodeRequiredJSON = %+v, %v", decoded, err)
	}
	if err := decodeRequiredJSON(httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{`)), &decoded); err == nil {
		t.Fatal("invalid JSON must fail")
	}
	if _, err := rawRequest(core.Invocation{}); err == nil {
		t.Fatal("rawRequest without request must fail")
	}
	if pathParam(core.Invocation{Payload: map[string]string{"user_id": "x"}}, "user_id") != "x" {
		t.Fatal("pathParam did not read payload")
	}
	if !hasScope("openid iam.admin", "iam.admin") || hasScope("openid", "iam.admin") {
		t.Fatal("hasScope result is wrong")
	}
	if nullable("") != nil || nullable("x") != "x" {
		t.Fatal("nullable returned unexpected value")
	}

	user, err := identitydomain.NewUser(identitydomain.NewUserParams{
		ID: identityInterfaceUserID, Email: "identity-interface@example.com", DisplayName: "Identity Interface",
		Status: identitydomain.UserActive, Locale: "en-US", CreatedAt: identityInterfaceNow, UpdatedAt: identityInterfaceNow,
	})
	if err != nil {
		t.Fatalf("new user: %v", err)
	}
	response := userResponse(user)
	if response["id"] != identityInterfaceUserID || response["locale"] != "en-US" || response["status"] != identitydomain.UserActive {
		t.Fatalf("userResponse = %+v", response)
	}
	registration := identitydomain.RegistrationRequest{
		ID: identityInterfaceRequestID, Email: "identity-interface@example.com", DisplayName: "Identity Interface",
		RequestedTenantID: identityInterfaceTenantID, Status: identitydomain.RegistrationPendingReview,
		CreatedAt: identityInterfaceNow, UpdatedAt: identityInterfaceNow,
	}
	registrationPayload := registrationResponse(registration)
	if registrationPayload["id"] != identityInterfaceRequestID || registrationPayload["reviewed_by_user_id"] != nil {
		t.Fatalf("registrationResponse = %+v", registrationPayload)
	}
	authMap := authUser(user)
	if authMap["id"] != identityInterfaceUserID || authMap["display_name"] != "Identity Interface" {
		t.Fatalf("authUser = %+v", authMap)
	}
	controller := &AuthController{}
	if controller.sessionTTL() != 12*time.Hour {
		t.Fatalf("default session TTL = %v", controller.sessionTTL())
	}
	controller.SessionAbsoluteTTL = time.Hour
	if controller.sessionTTL() != time.Hour {
		t.Fatalf("configured session TTL = %v", controller.sessionTTL())
	}
}

func TestIdentityInterfaceErrorMapping(t *testing.T) {
	api := &API{}
	tests := []struct {
		err  error
		want int
	}{
		{errUnauthorized, http.StatusUnauthorized},
		{errForbidden, http.StatusForbidden},
		{identitydomain.ErrNotFound, http.StatusNotFound},
		{errors.New("unknown"), http.StatusForbidden},
	}
	for _, test := range tests {
		reply := api.fail(test.err)
		if status, _ := reply.Attributes["api.status"].(int); status != test.want {
			t.Fatalf("fail(%v) status = %d, want %d", test.err, status, test.want)
		}
	}
}

func TestIdentityInterfaceValidateOrigin(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "http://example.com/auth/login", nil)
	request.Host = "example.com"
	if err := validateOrigin(request); err != nil {
		t.Fatalf("request without origin: %v", err)
	}
	request.Header.Set("Origin", "http://example.com")
	if err := validateOrigin(request); err != nil {
		t.Fatalf("same-origin request: %v", err)
	}
	request.Header.Set("Origin", "http://other.example.com")
	if err := validateOrigin(request); err == nil {
		t.Fatal("cross-origin request must fail")
	}
	request.Header.Set("Origin", "://invalid")
	if err := validateOrigin(request); err == nil {
		t.Fatal("invalid origin must fail")
	}
}
