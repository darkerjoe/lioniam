// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Tenancy admin API error and method coverage tests
// +----------------------------------------------------------------------
package interfaces

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/darkerjoe/liongo/core"
	oauthservice "github.com/darkerjoe/lioniam/oauth/service"
	tenancyservice "github.com/darkerjoe/lioniam/tenancy/service"
)

type tenancyInterfaceDeniedAuthz struct {
	err error
}

func (a tenancyInterfaceDeniedAuthz) CheckPlatformAdmin(context.Context, string) error {
	return a.err
}

func (a tenancyInterfaceDeniedAuthz) CheckTenantPermission(context.Context, string, string, string) error {
	return a.err
}

type tenancyInterfaceHandler func(*API, context.Context, core.Invocation) (core.Reply, error)

func tenancyInterfaceHandlers() []struct {
	name string
	call tenancyInterfaceHandler
} {
	return []struct {
		name string
		call tenancyInterfaceHandler
	}{
		{"AdminTenantsCollection", (*API).AdminTenantsCollection},
		{"AdminTenantItem", (*API).AdminTenantItem},
		{"AdminMembersCollection", (*API).AdminMembersCollection},
		{"AdminMemberItem", (*API).AdminMemberItem},
		{"AdminInvitationsCollection", (*API).AdminInvitationsCollection},
		{"AdminInvitationRevoke", (*API).AdminInvitationRevoke},
	}
}

func tenancyInterfaceStatus(t *testing.T, reply core.Reply, err error) int {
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

func tenancyInterfaceAPI(token oauthservice.AccessToken, tokenErr error, authz PermissionChecker) *API {
	return &API{Service: &tenancyservice.Service{}, Tokens: tenancyInterfaceTokens{token: token, err: tokenErr}, Authz: authz}
}

func TestTenancyInterfaceServiceAvailabilityAndAuthErrors(t *testing.T) {
	ctx := context.Background()
	validToken := oauthservice.AccessToken{SubjectID: "admin", SubjectType: "user", Scope: "iam.admin"}
	for _, handler := range tenancyInterfaceHandlers() {
		t.Run(handler.name, func(t *testing.T) {
			reply, err := handler.call(&API{}, ctx, core.Invocation{})
			if status := tenancyInterfaceStatus(t, reply, err); status != http.StatusServiceUnavailable {
				t.Fatalf("unavailable status = %d", status)
			}
			reply, err = handler.call(tenancyInterfaceAPI(validToken, nil, tenancyInterfaceAuthz{}), ctx, core.Invocation{})
			if status := tenancyInterfaceStatus(t, reply, err); status != http.StatusBadRequest {
				t.Fatalf("missing request status = %d", status)
			}
			reply, err = handler.call(tenancyInterfaceAPI(oauthservice.AccessToken{}, errors.New("bad token"), tenancyInterfaceAuthz{}),
				ctx, tenancyInterfaceInvocation(http.MethodGet, "/", "", nil))
			if status := tenancyInterfaceStatus(t, reply, err); status != http.StatusUnauthorized {
				t.Fatalf("bad token status = %d", status)
			}
			reply, err = handler.call(tenancyInterfaceAPI(oauthservice.AccessToken{SubjectID: "admin", SubjectType: "user", Scope: "openid"},
				nil, tenancyInterfaceAuthz{}), ctx, tenancyInterfaceInvocation(http.MethodGet, "/", "", nil))
			if status := tenancyInterfaceStatus(t, reply, err); status != http.StatusForbidden {
				t.Fatalf("missing scope status = %d", status)
			}
			reply, err = handler.call(tenancyInterfaceAPI(validToken, nil, tenancyInterfaceDeniedAuthz{err: errors.New("denied")}),
				ctx, tenancyInterfaceInvocation(http.MethodGet, "/", "", map[string]string{"tenant_id": "tenant-1"}))
			if status := tenancyInterfaceStatus(t, reply, err); status != http.StatusForbidden {
				t.Fatalf("denied authz status = %d", status)
			}
		})
	}
}

func TestTenancyInterfaceRequestValidationAndMethods(t *testing.T) {
	ctx := context.Background()
	validToken := oauthservice.AccessToken{SubjectID: "admin", SubjectType: "user", Scope: "iam.admin"}
	api := tenancyInterfaceAPI(validToken, nil, tenancyInterfaceAuthz{})
	tenantParams := map[string]string{"tenant_id": "tenant-1"}
	invocation := func(method, target, body string, params map[string]string) core.Invocation {
		return tenancyInterfaceInvocation(method, target, body, params)
	}
	checks := []struct {
		name string
		call tenancyInterfaceHandler
		inv  core.Invocation
		want int
	}{
		{"tenants invalid pagination", (*API).AdminTenantsCollection, invocation(http.MethodGet, "/admin/tenants?page=bad", "", nil), http.StatusBadRequest},
		{"tenants invalid json", (*API).AdminTenantsCollection, invocation(http.MethodPost, "/admin/tenants", "{", nil), http.StatusBadRequest},
		{"tenants unsupported settings", (*API).AdminTenantsCollection, invocation(http.MethodPost, "/admin/tenants", `{"settings":{}}`, nil), http.StatusBadRequest},
		{"tenants method", (*API).AdminTenantsCollection, invocation(http.MethodDelete, "/admin/tenants", "", nil), http.StatusMethodNotAllowed},
		{"tenant patch invalid json", (*API).AdminTenantItem, invocation(http.MethodPatch, "/admin/tenants/tenant-1", "{", tenantParams), http.StatusBadRequest},
		{"tenant patch settings", (*API).AdminTenantItem, invocation(http.MethodPatch, "/admin/tenants/tenant-1", `{"settings":{}}`, tenantParams), http.StatusBadRequest},
		{"tenant method", (*API).AdminTenantItem, invocation(http.MethodDelete, "/admin/tenants/tenant-1", "", tenantParams), http.StatusMethodNotAllowed},
		{"members invalid pagination", (*API).AdminMembersCollection, invocation(http.MethodGet, "/admin/tenants/tenant-1/members?size=0", "", tenantParams), http.StatusBadRequest},
		{"members invalid json", (*API).AdminMembersCollection, invocation(http.MethodPost, "/admin/tenants/tenant-1/members", "{", tenantParams), http.StatusBadRequest},
		{"members method", (*API).AdminMembersCollection, invocation(http.MethodDelete, "/admin/tenants/tenant-1/members", "", tenantParams), http.StatusMethodNotAllowed},
		{"member invalid json", (*API).AdminMemberItem, invocation(http.MethodPatch, "/admin/tenants/tenant-1/members/user-1", "{", map[string]string{"tenant_id": "tenant-1", "user_id": "user-1"}), http.StatusBadRequest},
		{"member method", (*API).AdminMemberItem, invocation(http.MethodPost, "/admin/tenants/tenant-1/members/user-1", "", map[string]string{"tenant_id": "tenant-1", "user_id": "user-1"}), http.StatusMethodNotAllowed},
		{"invitations invalid pagination", (*API).AdminInvitationsCollection, invocation(http.MethodGet, "/admin/tenants/tenant-1/invitations?page=0", "", tenantParams), http.StatusBadRequest},
		{"invitations invalid json", (*API).AdminInvitationsCollection, invocation(http.MethodPost, "/admin/tenants/tenant-1/invitations", "{", tenantParams), http.StatusBadRequest},
		{"invitations method", (*API).AdminInvitationsCollection, invocation(http.MethodDelete, "/admin/tenants/tenant-1/invitations", "", tenantParams), http.StatusMethodNotAllowed},
	}
	for _, check := range checks {
		t.Run(check.name, func(t *testing.T) {
			reply, err := check.call(api, ctx, check.inv)
			if status := tenancyInterfaceStatus(t, reply, err); status != check.want {
				t.Fatalf("status = %d, want %d", status, check.want)
			}
		})
	}
}
