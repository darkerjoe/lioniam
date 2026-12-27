// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Authz HTTP API handler tests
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
	authzdomain "github.com/darkerjoe/lioniam/authz/domain"
	authzservice "github.com/darkerjoe/lioniam/authz/service"
	oauthservice "github.com/darkerjoe/lioniam/oauth/service"
)

const (
	authzInterfaceUserID   = "019b0000-0000-7000-8000-000000002001"
	authzInterfaceTenantID = "019b0000-0000-7000-8000-000000002002"
	authzInterfaceRoleID   = "019b0000-0000-7000-8000-000000002003"
	authzInterfaceClientID = "019b0000-0000-7000-8000-000000002004"
)

var authzInterfaceNow = time.Now().UTC().Truncate(time.Second)

type authzInterfaceTokens struct {
	token oauthservice.AccessToken
	err   error
}

func (t authzInterfaceTokens) VerifyAccessToken(context.Context, string) (oauthservice.AccessToken, error) {
	return t.token, t.err
}

type authzInterfaceCall func(*API, context.Context, core.Invocation) (core.Reply, error)

func authzInterfaceHandlers() []struct {
	name   string
	method string
	call   authzInterfaceCall
} {
	return []struct {
		name   string
		method string
		call   authzInterfaceCall
	}{
		{"AdminMe", http.MethodGet, (*API).AdminMe},
		{"AdminRolesCollection", http.MethodGet, (*API).AdminRolesCollection},
		{"AdminRoleItem", http.MethodGet, (*API).AdminRoleItem},
		{"AdminPermissionsCollection", http.MethodGet, (*API).AdminPermissionsCollection},
		{"AdminPlatformAdminsCollection", http.MethodGet, (*API).AdminPlatformAdminsCollection},
		{"AdminPlatformAdminItem", http.MethodDelete, (*API).AdminPlatformAdminItem},
		{"AdminRolePermissions", http.MethodPut, (*API).AdminRolePermissions},
		{"AdminBindingsCollection", http.MethodGet, (*API).AdminBindingsCollection},
		{"AdminBindingItem", http.MethodDelete, (*API).AdminBindingItem},
		{"AdminGrantsCollection", http.MethodGet, (*API).AdminGrantsCollection},
		{"AdminGrantItem", http.MethodDelete, (*API).AdminGrantItem},
		{"Resolve", http.MethodPost, (*API).Resolve},
		{"Authorize", http.MethodPost, (*API).Authorize},
		{"AuthorizeBatch", http.MethodPost, (*API).AuthorizeBatch},
		{"Revision", http.MethodGet, (*API).Revision},
		{"GrantsCollection", http.MethodGet, (*API).GrantsCollection},
		{"DeleteGrant", http.MethodDelete, (*API).DeleteGrant},
	}
}

func authzInterfaceInvocation(method, target, body string, params map[string]string, token string) core.Invocation {
	request := httptest.NewRequest(method, target, strings.NewReader(body))
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	return core.Invocation{Attributes: map[string]any{"api.request": request}, Payload: params}
}

func authzInterfaceAPI(token oauthservice.AccessToken, err error) *API {
	return &API{Service: &authzservice.Service{}, Tokens: authzInterfaceTokens{token: token, err: err}}
}

func authzInterfaceAdminToken() oauthservice.AccessToken {
	return oauthservice.AccessToken{SubjectID: authzInterfaceUserID, SubjectType: "user", Scope: "iam.admin"}
}

func authzInterfaceRuntimeUserToken() oauthservice.AccessToken {
	return oauthservice.AccessToken{SubjectID: authzInterfaceUserID, SubjectType: "user", Scope: "iam.runtime"}
}

func authzInterfaceRuntimeServiceToken() oauthservice.AccessToken {
	return oauthservice.AccessToken{SubjectID: authzInterfaceClientID, ClientID: authzInterfaceClientID, SubjectType: "service", Scope: "iam.runtime"}
}

func authzInterfaceStatus(t *testing.T, reply core.Reply, err error) int {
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

func TestAuthzInterfaceServiceUnavailable(t *testing.T) {
	for _, handler := range authzInterfaceHandlers() {
		t.Run(handler.name, func(t *testing.T) {
			reply, err := handler.call(&API{}, context.Background(),
				authzInterfaceInvocation(http.MethodGet, "/", "", nil, ""))
			if status := authzInterfaceStatus(t, reply, err); status != http.StatusServiceUnavailable {
				t.Fatalf("status = %d, want 503", status)
			}
		})
	}
}

func TestAuthzInterfaceRequiresHTTPRequest(t *testing.T) {
	api := authzInterfaceAPI(authzInterfaceAdminToken(), nil)
	for _, handler := range authzInterfaceHandlers() {
		t.Run(handler.name, func(t *testing.T) {
			reply, err := handler.call(api, context.Background(), core.Invocation{})
			if status := authzInterfaceStatus(t, reply, err); status != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400", status)
			}
		})
	}
}

func TestAuthzInterfaceRequiresAuthentication(t *testing.T) {
	api := authzInterfaceAPI(oauthservice.AccessToken{}, errors.New("invalid token"))
	for _, handler := range authzInterfaceHandlers() {
		t.Run(handler.name, func(t *testing.T) {
			reply, err := handler.call(api, context.Background(), authzInterfaceInvocation(
				handler.method, "/", "", nil, "bad-token"))
			if status := authzInterfaceStatus(t, reply, err); status != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", status)
			}
		})
	}
}

func TestAuthzInterfaceForbiddenScopes(t *testing.T) {
	adminAPI := authzInterfaceAPI(oauthservice.AccessToken{SubjectID: authzInterfaceUserID, SubjectType: "service", Scope: "iam.admin"}, nil)
	for _, handler := range authzInterfaceHandlers() {
		if handler.name == "Resolve" || handler.name == "Authorize" || handler.name == "AuthorizeBatch" ||
			handler.name == "Revision" || handler.name == "GrantsCollection" || handler.name == "DeleteGrant" {
			continue
		}
		t.Run("admin "+handler.name, func(t *testing.T) {
			reply, err := handler.call(adminAPI, context.Background(), authzInterfaceInvocation(
				handler.method, "/", "", nil, "token"))
			if status := authzInterfaceStatus(t, reply, err); status != http.StatusForbidden {
				t.Fatalf("status = %d, want 403", status)
			}
		})
	}
	runtimeAPI := authzInterfaceAPI(oauthservice.AccessToken{SubjectID: authzInterfaceUserID, SubjectType: "user", Scope: "iam.admin"}, nil)
	for _, handler := range authzInterfaceHandlers() {
		if handler.name != "Resolve" && handler.name != "Authorize" && handler.name != "AuthorizeBatch" && handler.name != "Revision" {
			continue
		}
		t.Run("runtime "+handler.name, func(t *testing.T) {
			reply, err := handler.call(runtimeAPI, context.Background(), authzInterfaceInvocation(
				handler.method, "/", "", nil, "token"))
			if status := authzInterfaceStatus(t, reply, err); status != http.StatusForbidden {
				t.Fatalf("status = %d, want 403", status)
			}
		})
	}
	serviceAPI := authzInterfaceAPI(oauthservice.AccessToken{SubjectID: authzInterfaceUserID, SubjectType: "user", Scope: "iam.runtime"}, nil)
	for _, handler := range authzInterfaceHandlers() {
		if handler.name != "GrantsCollection" && handler.name != "DeleteGrant" {
			continue
		}
		t.Run("service "+handler.name, func(t *testing.T) {
			reply, err := handler.call(serviceAPI, context.Background(), authzInterfaceInvocation(
				handler.method, "/", "", map[string]string{"grant_id": "019b0000-0000-7000-8000-000000002009"}, "token"))
			if status := authzInterfaceStatus(t, reply, err); status != http.StatusForbidden {
				t.Fatalf("status = %d, want 403", status)
			}
		})
	}
}

func TestAuthzInterfaceValidationPaths(t *testing.T) {
	adminAPI := authzInterfaceAPI(authzInterfaceAdminToken(), nil)
	userAPI := authzInterfaceAPI(authzInterfaceRuntimeUserToken(), nil)
	serviceAPI := authzInterfaceAPI(authzInterfaceRuntimeServiceToken(), nil)
	params := map[string]string{
		"tenant_id": authzInterfaceTenantID, "role_id": authzInterfaceRoleID,
		"binding_id": "019b0000-0000-7000-8000-000000002005", "grant_id": "019b0000-0000-7000-8000-000000002006",
		"user_id": authzInterfaceUserID,
	}
	tests := []struct {
		name   string
		api    *API
		call   authzInterfaceCall
		method string
		target string
		body   string
		params map[string]string
		want   int
	}{
		{"me", adminAPI, (*API).AdminMe, http.MethodGet, "/", "", nil, http.StatusBadRequest},
		{"list roles", adminAPI, (*API).AdminRolesCollection, http.MethodGet, "/", "", params, http.StatusBadRequest},
		{"create role invalid json", adminAPI, (*API).AdminRolesCollection, http.MethodPost, "/", `{`, params, http.StatusBadRequest},
		{"roles wrong method", adminAPI, (*API).AdminRolesCollection, http.MethodPut, "/", "", params, http.StatusMethodNotAllowed},
		{"get role", adminAPI, (*API).AdminRoleItem, http.MethodGet, "/", "", params, http.StatusBadRequest},
		{"patch role invalid json", adminAPI, (*API).AdminRoleItem, http.MethodPatch, "/", `{`, params, http.StatusBadRequest},
		{"delete role", adminAPI, (*API).AdminRoleItem, http.MethodDelete, "/", "", params, http.StatusBadRequest},
		{"role wrong method", adminAPI, (*API).AdminRoleItem, http.MethodPut, "/", "", params, http.StatusMethodNotAllowed},
		{"list permissions", adminAPI, (*API).AdminPermissionsCollection, http.MethodGet, "/", "", nil, http.StatusBadRequest},
		{"permissions wrong method", adminAPI, (*API).AdminPermissionsCollection, http.MethodPost, "/", "", nil, http.StatusMethodNotAllowed},
		{"list platform admins", adminAPI, (*API).AdminPlatformAdminsCollection, http.MethodGet, "/", "", nil, http.StatusBadRequest},
		{"grant platform admin invalid json", adminAPI, (*API).AdminPlatformAdminsCollection, http.MethodPost, "/", `{`, nil, http.StatusBadRequest},
		{"platform admins wrong method", adminAPI, (*API).AdminPlatformAdminsCollection, http.MethodPut, "/", "", nil, http.StatusMethodNotAllowed},
		{"revoke platform admin", adminAPI, (*API).AdminPlatformAdminItem, http.MethodDelete, "/", "", params, http.StatusBadRequest},
		{"platform admin item wrong method", adminAPI, (*API).AdminPlatformAdminItem, http.MethodGet, "/", "", params, http.StatusMethodNotAllowed},
		{"role permissions wrong method", adminAPI, (*API).AdminRolePermissions, http.MethodGet, "/", "", params, http.StatusMethodNotAllowed},
		{"role permissions invalid json", adminAPI, (*API).AdminRolePermissions, http.MethodPut, "/", `{`, params, http.StatusBadRequest},
		{"list bindings", adminAPI, (*API).AdminBindingsCollection, http.MethodGet, "/", "", params, http.StatusBadRequest},
		{"create binding invalid json", adminAPI, (*API).AdminBindingsCollection, http.MethodPost, "/", `{`, params, http.StatusBadRequest},
		{"bindings wrong method", adminAPI, (*API).AdminBindingsCollection, http.MethodPut, "/", "", params, http.StatusMethodNotAllowed},
		{"delete binding", adminAPI, (*API).AdminBindingItem, http.MethodDelete, "/", "", params, http.StatusBadRequest},
		{"binding item wrong method", adminAPI, (*API).AdminBindingItem, http.MethodGet, "/", "", params, http.StatusMethodNotAllowed},
		{"list admin grants", adminAPI, (*API).AdminGrantsCollection, http.MethodGet, "/", "", params, http.StatusBadRequest},
		{"create admin grant invalid json", adminAPI, (*API).AdminGrantsCollection, http.MethodPost, "/", `{`, params, http.StatusBadRequest},
		{"admin grants wrong method", adminAPI, (*API).AdminGrantsCollection, http.MethodPut, "/", "", params, http.StatusMethodNotAllowed},
		{"delete admin grant", adminAPI, (*API).AdminGrantItem, http.MethodDelete, "/", "", params, http.StatusBadRequest},
		{"admin grant item wrong method", adminAPI, (*API).AdminGrantItem, http.MethodGet, "/", "", params, http.StatusMethodNotAllowed},
		{"resolve invalid json", userAPI, (*API).Resolve, http.MethodPost, "/", `{`, nil, http.StatusBadRequest},
		{"resolve unavailable dependencies", userAPI, (*API).Resolve, http.MethodPost, "/", `{}`, nil, http.StatusBadRequest},
		{"authorize invalid json", userAPI, (*API).Authorize, http.MethodPost, "/", `{`, nil, http.StatusBadRequest},
		{"authorize unavailable dependencies", userAPI, (*API).Authorize, http.MethodPost, "/", `{"tenant_id":"` + authzInterfaceTenantID + `"}`, nil, http.StatusBadRequest},
		{"authorize batch invalid json", userAPI, (*API).AuthorizeBatch, http.MethodPost, "/", `{`, nil, http.StatusBadRequest},
		{"authorize batch empty", userAPI, (*API).AuthorizeBatch, http.MethodPost, "/", `{"requests":[]}`, nil, http.StatusOK},
		{"revision unavailable", userAPI, (*API).Revision, http.MethodGet, "/?tenant_id=" + authzInterfaceTenantID, "", nil, http.StatusBadRequest},
		{"grants invalid json", serviceAPI, (*API).GrantsCollection, http.MethodPost, "/", `{`, nil, http.StatusBadRequest},
		{"list grants unavailable", serviceAPI, (*API).GrantsCollection, http.MethodGet, "/", "", nil, http.StatusBadRequest},
		{"grants wrong method", serviceAPI, (*API).GrantsCollection, http.MethodPut, "/", "", nil, http.StatusMethodNotAllowed},
		{"delete grant missing id", serviceAPI, (*API).DeleteGrant, http.MethodDelete, "/", "", nil, http.StatusBadRequest},
		{"delete grant unavailable", serviceAPI, (*API).DeleteGrant, http.MethodDelete, "/", "", params, http.StatusBadRequest},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			reply, err := test.call(test.api, context.Background(), authzInterfaceInvocation(
				test.method, test.target, test.body, test.params, "token"))
			if status := authzInterfaceStatus(t, reply, err); status != test.want {
				t.Fatalf("status = %d, want %d: %+v", status, test.want, reply)
			}
		})
	}
}

func TestAuthzInterfaceHelpers(t *testing.T) {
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
	if _, err := rawRequest(core.Invocation{}); err == nil {
		t.Fatal("rawRequest without request must fail")
	}
	if pathParam(core.Invocation{Payload: map[string]string{"tenant_id": "x"}}, "tenant_id") != "x" {
		t.Fatal("pathParam did not read payload")
	}
	if !hasScope("iam.runtime iam.admin", "iam.admin") || hasScope("iam.runtime", "iam.admin") {
		t.Fatal("hasScope result is wrong")
	}
	var decoded struct {
		TenantID string `json:"tenant_id"`
	}
	if err := decodeOptionalJSON(httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"tenant_id":"t"}`)), &decoded); err != nil || decoded.TenantID != "t" {
		t.Fatalf("decodeOptionalJSON = %+v, %v", decoded, err)
	}
	if err := decodeOptionalJSON(httptest.NewRequest(http.MethodPost, "/", strings.NewReader("")), &decoded); err != nil {
		t.Fatalf("empty optional JSON must be accepted: %v", err)
	}
	if err := decodeOptionalJSON(httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{`)), &decoded); err == nil {
		t.Fatal("invalid optional JSON must fail")
	}
	authorizeRequest := toAuthorizeRequest(authorizeBody{
		TenantID: authzInterfaceTenantID, Action: "iam.role.manage",
		Resource: struct {
			Type       string         `json:"type"`
			ID         string         `json:"id"`
			Attributes map[string]any `json:"attributes"`
		}{Type: "iam.role", ID: "role-1"},
	})
	if authorizeRequest.TenantID != authzInterfaceTenantID || authorizeRequest.ResourceType != "iam.role" || authorizeRequest.ResourceID != "role-1" {
		t.Fatalf("toAuthorizeRequest = %+v", authorizeRequest)
	}
}

func TestAuthzInterfaceErrorMapping(t *testing.T) {
	api := &API{}
	tests := []struct {
		err  error
		want int
	}{
		{errUnauthorized, http.StatusUnauthorized},
		{errForbidden, http.StatusForbidden},
		{authzdomain.ErrUserInactive, http.StatusForbidden},
		{authzdomain.ErrTenantUnavailable, http.StatusForbidden},
		{authzdomain.ErrTenantForbidden, http.StatusForbidden},
		{authzdomain.ErrPermissionNotFound, http.StatusBadRequest},
		{authzdomain.ErrResourceTypeMismatch, http.StatusBadRequest},
		{authzdomain.ErrGrantNotFound, http.StatusNotFound},
		{authzdomain.ErrGrantConflict, http.StatusConflict},
		{authzdomain.ErrConflict, http.StatusConflict},
		{authzdomain.ErrForbidden, http.StatusForbidden},
		{authzdomain.ErrNotFound, http.StatusNotFound},
		{errors.New("unknown"), http.StatusBadRequest},
	}
	for _, test := range tests {
		reply := api.fail(test.err)
		if status, _ := reply.Attributes["api.status"].(int); status != test.want {
			t.Fatalf("fail(%v) status = %d, want %d", test.err, status, test.want)
		}
	}
}

func TestAuthzInterfaceResponseMappers(t *testing.T) {
	admin := adminContextResponse(authzservice.AdminContext{
		UserID: authzInterfaceUserID, DisplayName: "Admin", PlatformAdmin: true,
		Tenants: []authzservice.AdminTenant{{TenantID: authzInterfaceTenantID, Name: "Tenant", Admin: true}},
	})
	if admin["platform_admin"] != true || len(admin["tenants"].([]map[string]any)) != 1 {
		t.Fatalf("adminContextResponse = %+v", admin)
	}
	role := roleResponse(authzdomain.Role{ID: authzInterfaceRoleID, TenantID: authzInterfaceTenantID, Code: "custom", Name: "Custom"})
	if role["code"] != "custom" || len(role["permission_ids"].([]string)) != 0 {
		t.Fatalf("roleResponse = %+v", role)
	}
	permission := permissionResponse(applicationdomain.Permission{ID: "perm-1", PermissionKey: "iam.role.manage"})
	if permission["permission_key"] != "iam.role.manage" {
		t.Fatalf("permissionResponse = %+v", permission)
	}
	platformAdmin := platformAdminResponse(authzdomain.PlatformAdmin{UserID: authzInterfaceUserID, DisplayName: "Admin"})
	if platformAdmin["granted_by_user_id"] != nil {
		t.Fatalf("platformAdminResponse = %+v", platformAdmin)
	}
	binding := bindingResponse(authzdomain.RoleBinding{ID: "binding-1", TenantID: authzInterfaceTenantID, SubjectID: authzInterfaceUserID})
	if binding["granted_by_user_id"] != nil {
		t.Fatalf("bindingResponse = %+v", binding)
	}
	principal := principalResponse(authzdomain.Principal{UserID: authzInterfaceUserID, SubjectID: authzInterfaceUserID, SubjectType: "user"})
	if len(principal["tenant_ids"].([]string)) != 0 || principal["attributes"] == nil {
		t.Fatalf("principalResponse = %+v", principal)
	}
	decision := decisionResponse(authzdomain.Decision{Allow: true, Reason: "role_permission", Fields: map[string][]string{"read": {"*"}}})
	if decision["allow"] != true || decision["fields"] == nil {
		t.Fatalf("decisionResponse = %+v", decision)
	}
	decision = decisionResponse(authzdomain.Decision{})
	if _, exists := decision["fields"]; exists {
		t.Fatalf("decisionResponse with no fields = %+v", decision)
	}
	grant := grantResponse(authzdomain.ResourceGrant{ID: "grant-1", TenantID: authzInterfaceTenantID, PermissionKey: "iam.role.manage"})
	if grant["granted_by_user_id"] != nil || grant["permission_key"] != "iam.role.manage" {
		t.Fatalf("grantResponse = %+v", grant)
	}
}
