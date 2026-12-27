// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Application admin API handler tests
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
	applicationdomain "github.com/darkerjoe/lioniam/application/domain"
	applicationservice "github.com/darkerjoe/lioniam/application/service"
	oauthservice "github.com/darkerjoe/lioniam/oauth/service"
)

const (
	appInterfaceAdminUser = "019b0000-0000-7000-8000-000000001001"
	appInterfaceAppID     = "019b0000-0000-7000-8000-000000001002"
	appInterfaceRequestID = "019b0000-0000-7000-8000-000000001003"
)

var appInterfaceNow = time.Now().UTC().Truncate(time.Second)

type appInterfaceTokens struct {
	token oauthservice.AccessToken
	err   error
}

func (t appInterfaceTokens) VerifyAccessToken(context.Context, string) (oauthservice.AccessToken, error) {
	return t.token, t.err
}

type appInterfaceAuthz struct {
	err error
}

func (a appInterfaceAuthz) CheckPlatformAdmin(context.Context, string) error {
	return a.err
}

type appInterfaceCall func(*API, context.Context, core.Invocation) (core.Reply, error)

func appInterfaceHandlers() []struct {
	name string
	call appInterfaceCall
} {
	return []struct {
		name string
		call appInterfaceCall
	}{
		{"CreateApplicationRequest", (*API).CreateApplicationRequest},
		{"AdminApplicationsCollection", (*API).AdminApplicationsCollection},
		{"AdminApplicationItem", (*API).AdminApplicationItem},
		{"AdminApplicationEvents", (*API).AdminApplicationEvents},
		{"AdminDomainEvents", (*API).AdminDomainEvents},
		{"AdminApplicationRequestEvents", (*API).AdminApplicationRequestEvents},
		{"AdminDisableApplication", (*API).AdminDisableApplication},
		{"AdminEnableApplication", (*API).AdminEnableApplication},
		{"AdminSecretsCollection", (*API).AdminSecretsCollection},
		{"AdminSecretRetire", (*API).AdminSecretRetire},
		{"AdminSecretRevoke", (*API).AdminSecretRevoke},
		{"AdminResourceTypeCreate", (*API).AdminResourceTypeCreate},
		{"AdminPermissionCreate", (*API).AdminPermissionCreate},
		{"AdminRequestsCollection", (*API).AdminRequestsCollection},
		{"AdminRequestApprove", (*API).AdminRequestApprove},
		{"AdminRequestReject", (*API).AdminRequestReject},
	}
}

func appInterfaceInvocation(method, target, body string, params map[string]string, authorized bool) core.Invocation {
	request := httptest.NewRequest(method, target, strings.NewReader(body))
	if authorized {
		request.Header.Set("Authorization", "Bearer test-token")
	}
	return core.Invocation{Attributes: map[string]any{"api.request": request}, Payload: params}
}

func appInterfaceAPI(token oauthservice.AccessToken, tokenErr, authzErr error) *API {
	return &API{
		Service: &applicationservice.Service{},
		Tokens:  appInterfaceTokens{token: token, err: tokenErr},
		Authz:   appInterfaceAuthz{err: authzErr},
	}
}

func appInterfaceAdminToken() oauthservice.AccessToken {
	return oauthservice.AccessToken{SubjectID: appInterfaceAdminUser, SubjectType: "user", Scope: "iam.admin"}
}

func appInterfaceStatus(t *testing.T, reply core.Reply, err error) int {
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

func TestApplicationInterfaceServiceUnavailable(t *testing.T) {
	for _, handler := range appInterfaceHandlers() {
		t.Run(handler.name, func(t *testing.T) {
			api := &API{}
			reply, err := handler.call(api, context.Background(), appInterfaceInvocation(http.MethodGet, "/", "", nil, false))
			if status := appInterfaceStatus(t, reply, err); status != http.StatusServiceUnavailable {
				t.Fatalf("status = %d, want 503", status)
			}
		})
	}
}

func TestApplicationInterfaceRequiresHTTPRequest(t *testing.T) {
	api := appInterfaceAPI(appInterfaceAdminToken(), nil, nil)
	for _, handler := range appInterfaceHandlers() {
		t.Run(handler.name, func(t *testing.T) {
			reply, err := handler.call(api, context.Background(), core.Invocation{})
			if status := appInterfaceStatus(t, reply, err); status != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400", status)
			}
		})
	}
}

func TestApplicationInterfaceRequiresAuthentication(t *testing.T) {
	api := appInterfaceAPI(oauthservice.AccessToken{}, errors.New("invalid token"), nil)
	for _, handler := range appInterfaceHandlers() {
		t.Run(handler.name, func(t *testing.T) {
			reply, err := handler.call(api, context.Background(), appInterfaceInvocation(
				http.MethodGet, "/", "", map[string]string{"app_id": appInterfaceAppID}, true))
			if status := appInterfaceStatus(t, reply, err); status != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", status)
			}
		})
	}
}

func TestApplicationInterfaceAdminRequiresPlatformAdmin(t *testing.T) {
	api := appInterfaceAPI(appInterfaceAdminToken(), nil, errors.New("not platform admin"))
	for _, handler := range appInterfaceHandlers() {
		if handler.name == "CreateApplicationRequest" {
			continue
		}
		t.Run(handler.name, func(t *testing.T) {
			reply, err := handler.call(api, context.Background(), appInterfaceInvocation(
				http.MethodGet, "/", "", map[string]string{"app_id": appInterfaceAppID}, true))
			if status := appInterfaceStatus(t, reply, err); status != http.StatusForbidden {
				t.Fatalf("status = %d, want 403", status)
			}
		})
	}
}

func TestApplicationInterfaceRuntimeScopeRequired(t *testing.T) {
	api := appInterfaceAPI(oauthservice.AccessToken{SubjectID: appInterfaceAdminUser, SubjectType: "user", Scope: "openid"}, nil, nil)
	reply, err := api.CreateApplicationRequest(context.Background(), appInterfaceInvocation(
		http.MethodPost, "/v1/applications", `{}`, nil, true))
	if status := appInterfaceStatus(t, reply, err); status != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", status)
	}
}

func TestApplicationInterfaceValidationPaths(t *testing.T) {
	runtimeAPI := appInterfaceAPI(oauthservice.AccessToken{SubjectID: appInterfaceAdminUser, SubjectType: "user", Scope: "iam.runtime"}, nil, nil)
	adminAPI := appInterfaceAPI(appInterfaceAdminToken(), nil, nil)
	params := map[string]string{"app_id": appInterfaceAppID, "id": appInterfaceRequestID, "secret_id": "019b0000-0000-7000-8000-000000001004"}
	tests := []struct {
		name   string
		api    *API
		call   appInterfaceCall
		method string
		target string
		body   string
		params map[string]string
		want   int
	}{
		{"create request invalid json", runtimeAPI, (*API).CreateApplicationRequest, http.MethodPost, "/v1/applications", `{`, nil, http.StatusBadRequest},
		{"list applications repository unavailable", adminAPI, (*API).AdminApplicationsCollection, http.MethodGet, "/v1/admin/applications", "", params, http.StatusBadRequest},
		{"list applications invalid json", adminAPI, (*API).AdminApplicationsCollection, http.MethodPost, "/v1/admin/applications", `{`, params, http.StatusBadRequest},
		{"application item missing", adminAPI, (*API).AdminApplicationItem, http.MethodGet, "/v1/admin/applications/x", "", map[string]string{"app_id": "not-a-uuid"}, http.StatusNotFound},
		{"application events missing", adminAPI, (*API).AdminApplicationEvents, http.MethodGet, "/v1/admin/applications/x/events", "", map[string]string{"app_id": "not-a-uuid"}, http.StatusNotFound},
		{"domain events invalid type", adminAPI, (*API).AdminDomainEvents, http.MethodGet, "/v1/admin/events?aggregate_type=bad&aggregate_id=" + appInterfaceAppID, "", nil, http.StatusBadRequest},
		{"domain events missing aggregate id", adminAPI, (*API).AdminDomainEvents, http.MethodGet, "/v1/admin/events?aggregate_type=application", "", nil, http.StatusBadRequest},
		{"request events missing", adminAPI, (*API).AdminApplicationRequestEvents, http.MethodGet, "/v1/admin/application-requests/x/events", "", map[string]string{"id": "not-a-uuid"}, http.StatusNotFound},
		{"disable missing", adminAPI, (*API).AdminDisableApplication, http.MethodPost, "/v1/admin/applications/x/disable", "", map[string]string{"app_id": "not-a-uuid"}, http.StatusNotFound},
		{"enable missing", adminAPI, (*API).AdminEnableApplication, http.MethodPost, "/v1/admin/applications/x/enable", "", map[string]string{"app_id": "not-a-uuid"}, http.StatusNotFound},
		{"secrets missing app", adminAPI, (*API).AdminSecretsCollection, http.MethodGet, "/v1/admin/applications/x/secrets", "", map[string]string{"app_id": "not-a-uuid"}, http.StatusNotFound},
		{"create secret missing app", adminAPI, (*API).AdminSecretsCollection, http.MethodPost, "/v1/admin/applications/x/secrets", "", map[string]string{"app_id": "not-a-uuid"}, http.StatusNotFound},
		{"retire secret unavailable", adminAPI, (*API).AdminSecretRetire, http.MethodPost, "/v1/admin/applications/x/secrets/y/retire", "", params, http.StatusBadRequest},
		{"revoke secret unavailable", adminAPI, (*API).AdminSecretRevoke, http.MethodPost, "/v1/admin/applications/x/secrets/y/revoke", "", params, http.StatusBadRequest},
		{"resource type invalid json", adminAPI, (*API).AdminResourceTypeCreate, http.MethodPost, "/v1/admin/applications/x/resource-types", `{`, params, http.StatusBadRequest},
		{"permission missing app", adminAPI, (*API).AdminPermissionCreate, http.MethodPost, "/v1/admin/applications/x/permissions", `{}`, map[string]string{"app_id": "not-a-uuid"}, http.StatusNotFound},
		{"requests wrong method", adminAPI, (*API).AdminRequestsCollection, http.MethodPost, "/v1/admin/application-requests", "", nil, http.StatusMethodNotAllowed},
		{"approve missing request", adminAPI, (*API).AdminRequestApprove, http.MethodPost, "/v1/admin/application-requests//approve", "", nil, http.StatusBadRequest},
		{"reject invalid json", adminAPI, (*API).AdminRequestReject, http.MethodPost, "/v1/admin/application-requests/x/reject", `{`, params, http.StatusBadRequest},
		{"reject missing request", adminAPI, (*API).AdminRequestReject, http.MethodPost, "/v1/admin/application-requests/x/reject", `{"reason":"no"}`, map[string]string{"id": ""}, http.StatusBadRequest},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			reply, err := test.call(test.api, context.Background(), appInterfaceInvocation(
				test.method, test.target, test.body, test.params, true))
			if status := appInterfaceStatus(t, reply, err); status != test.want {
				t.Fatalf("status = %d, want %d: %+v", status, test.want, reply)
			}
		})
	}
}

func TestApplicationInterfaceHelpers(t *testing.T) {
	if page, size, err := parsePagination(httptest.NewRequest(http.MethodGet, "/?page=3&size=50", nil)); err != nil || page != 3 || size != 50 {
		t.Fatalf("parsePagination = %d %d %v", page, size, err)
	}
	for _, raw := range []string{"/?page=0", "/?page=x", "/?size=0", "/?size=101", "/?size=x"} {
		if _, _, err := parsePagination(httptest.NewRequest(http.MethodGet, raw, nil)); err == nil {
			t.Fatalf("parsePagination(%s) should fail", raw)
		}
	}
	var decoded struct {
		Name string `json:"name"`
	}
	if err := decodeRequiredJSON(httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"name":"demo"}`)), &decoded); err != nil || decoded.Name != "demo" {
		t.Fatalf("decodeRequiredJSON = %+v, %v", decoded, err)
	}
	if err := decodeRequiredJSON(httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{`)), &decoded); err == nil {
		t.Fatal("invalid JSON must fail")
	}
	reply := pageReply([]string{"a"}, 2, 2, 5)
	envelope, ok := reply.Data.(core.Envelope)
	if !ok || envelope.Meta == nil || envelope.Meta.Page != 2 || envelope.Meta.Size != 2 ||
		envelope.Meta.Total != 5 || envelope.Meta.Pages != 3 {
		t.Fatalf("pageReply data = %+v", reply.Data)
	}
	if pathParam(core.Invocation{Payload: map[string]string{"app_id": "x"}}, "app_id") != "x" {
		t.Fatal("pathParam did not read payload")
	}
	if pathParam(core.Invocation{}, "app_id") != "" {
		t.Fatal("pathParam without payload must be empty")
	}
	if !hasScope("openid iam.admin", "iam.admin") || hasScope("openid", "iam.admin") {
		t.Fatal("hasScope result is wrong")
	}
	if _, err := rawRequest(core.Invocation{}); err == nil {
		t.Fatal("rawRequest without request must fail")
	}
	if _, err := rawRequest(core.Invocation{Attributes: map[string]any{"api.request": "wrong"}}); err == nil {
		t.Fatal("rawRequest with wrong type must fail")
	}
}

func TestApplicationInterfaceErrorMapping(t *testing.T) {
	api := &API{}
	tests := []struct {
		err  error
		want int
	}{
		{errUnauthorized, http.StatusUnauthorized},
		{errForbidden, http.StatusForbidden},
		{applicationdomain.ErrForbidden, http.StatusForbidden},
		{applicationdomain.ErrNotFound, http.StatusNotFound},
		{applicationdomain.ErrRequestNotFound, http.StatusNotFound},
		{applicationdomain.ErrSecretNotFound, http.StatusNotFound},
		{applicationdomain.ErrAlreadyExists, http.StatusConflict},
		{applicationdomain.ErrInvalidState, http.StatusConflict},
		{applicationdomain.ErrInvalidCatalog, http.StatusBadRequest},
		{errors.New("unknown"), http.StatusBadRequest},
	}
	for _, test := range tests {
		reply := api.fail(test.err)
		if status, _ := reply.Attributes["api.status"].(int); status != test.want {
			t.Fatalf("fail(%v) status = %d, want %d", test.err, status, test.want)
		}
	}
}

func appInterfaceApplication(t *testing.T) applicationdomain.Application {
	t.Helper()
	app, err := applicationdomain.NewApplication(applicationdomain.NewApplicationParams{
		AppID: appInterfaceAppID, Slug: "interface-app", Name: "Interface App",
		Status: applicationdomain.StatusActive, ClientType: applicationdomain.ClientConfidential,
		TokenEndpointAuthMethod: applicationdomain.AuthMethodBasic, AllowedGrantTypes: []string{"authorization_code"},
		RedirectURIs: []string{"https://interface.example.com/callback"}, AllowedScopes: []string{"openid"},
		CreatedByUserID: appInterfaceAdminUser, CreatedAt: appInterfaceNow, UpdatedAt: appInterfaceNow,
	})
	if err != nil {
		t.Fatalf("new application: %v", err)
	}
	return app
}

func TestApplicationInterfaceResponseMappers(t *testing.T) {
	app := appInterfaceApplication(t)
	response := applicationResponse(app)
	if response["app_id"] != appInterfaceAppID || response["client_type"] != applicationdomain.ClientConfidential || response["created_by_user_id"] != appInterfaceAdminUser {
		t.Fatalf("applicationResponse = %+v", response)
	}
	created := createdApplicationResponse(app, "raw-secret")
	if created["app_secret"] != "raw-secret" {
		t.Fatalf("createdApplicationResponse = %+v", created)
	}
	created = createdApplicationResponse(app, "")
	if created["app_secret"] != nil {
		t.Fatalf("public createdApplicationResponse = %+v", created)
	}
	secret := secretResponse(applicationservice.SecretView{
		ID: "secret-1", AppID: appInterfaceAppID, SecretPrefix: "liam_abc", Status: applicationdomain.SecretActive,
		CreatedAt: appInterfaceNow, CreatedByUserID: appInterfaceAdminUser,
	})
	if secret["id"] != "secret-1" || secret["created_by_user_id"] != appInterfaceAdminUser {
		t.Fatalf("secretResponse = %+v", secret)
	}
	request, err := applicationdomain.NewApplicationRequest(applicationdomain.NewApplicationRequestParams{
		ID: appInterfaceRequestID, ApplicantUserID: appInterfaceAdminUser, Name: "Interface Request",
		Slug: "interface-request", RedirectURIs: []string{"https://interface.example.com/callback"},
		AllowedGrantTypes: []string{"authorization_code"}, AllowedScopes: []string{"openid"},
		Status: applicationdomain.RequestPendingReview, CreatedAt: appInterfaceNow, UpdatedAt: appInterfaceNow,
	})
	if err != nil {
		t.Fatalf("new application request: %v", err)
	}
	requestPayload := requestResponse(request)
	if requestPayload["id"] != appInterfaceRequestID || requestPayload["reviewer_user_id"] != nil {
		t.Fatalf("requestResponse = %+v", requestPayload)
	}
	resourceType := resourceTypeResponse(applicationdomain.ResourceType{ID: "rt-1", AppID: appInterfaceAppID, Key: "workflow"})
	if resourceType["key"] != "workflow" {
		t.Fatalf("resourceTypeResponse = %+v", resourceType)
	}
	permission := permissionResponse(applicationdomain.Permission{ID: "perm-1", PermissionKey: "interface-app.workflow.read"})
	if permission["permission_key"] != "interface-app.workflow.read" {
		t.Fatalf("permissionResponse = %+v", permission)
	}
	event := applicationdomain.EventHistoryRecord{EventID: "event-1", AggregateType: "application", AggregateID: appInterfaceAppID, Payload: []byte(`{"ok":true}`)}
	if eventHistoryResponse(event)["event_id"] != "event-1" {
		t.Fatalf("eventHistoryResponse = %+v", eventHistoryResponse(event))
	}
	if applicationEventResponse(event)["app_id"] != appInterfaceAppID {
		t.Fatalf("applicationEventResponse = %+v", applicationEventResponse(event))
	}
}
