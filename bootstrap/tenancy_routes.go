// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: 租户、成员与邀请管理 Route/Action 注册（M4）
// +----------------------------------------------------------------------
package bootstrap

import (
	"github.com/darkerjoe/liongo"
	"github.com/darkerjoe/liongo/core"
	tenancyinterfaces "github.com/darkerjoe/lioniam/tenancy/interfaces"
)

func registerTenancyAdminRoutes(app *liongo.App, api *tenancyinterfaces.API) error {
	if api == nil {
		return nil
	}
	actions := map[string]core.DispatchHandler{
		"admin.tenants.collection":            api.AdminTenantsCollection,
		"admin.tenants.item":                  api.AdminTenantItem,
		"admin.tenant_members.collection":     api.AdminMembersCollection,
		"admin.tenant_members.item":           api.AdminMemberItem,
		"admin.tenant_invitations.collection": api.AdminInvitationsCollection,
		"admin.tenant_invitations.revoke":     api.AdminInvitationRevoke,
	}
	for name, handler := range actions {
		if err := app.RegisterAction(name, handler); err != nil {
			return err
		}
	}
	routes := []*core.RouteSpec{
		{RouteName: "admin.tenants.collection", ActionName: "admin.tenants.collection", Protocols: []string{"http"}, Operations: []string{"GET", "POST"}, Target: "/v1/admin/tenants"},
		{RouteName: "admin.tenants.item", ActionName: "admin.tenants.item", Protocols: []string{"http"}, Operations: []string{"GET", "PATCH"}, Target: "/v1/admin/tenants/{tenant_id}"},
		{RouteName: "admin.tenant_members.collection", ActionName: "admin.tenant_members.collection", Protocols: []string{"http"}, Operations: []string{"GET", "POST"}, Target: "/v1/admin/tenants/{tenant_id}/members"},
		{RouteName: "admin.tenant_members.item", ActionName: "admin.tenant_members.item", Protocols: []string{"http"}, Operations: []string{"PATCH", "DELETE"}, Target: "/v1/admin/tenants/{tenant_id}/members/{user_id}"},
		{RouteName: "admin.tenant_invitations.collection", ActionName: "admin.tenant_invitations.collection", Protocols: []string{"http"}, Operations: []string{"GET", "POST"}, Target: "/v1/admin/tenants/{tenant_id}/invitations"},
		{RouteName: "admin.tenant_invitations.revoke", ActionName: "admin.tenant_invitations.revoke", Protocols: []string{"http"}, Operations: []string{"POST"}, Target: "/v1/admin/tenants/{tenant_id}/invitations/{invitation_id}/revoke"},
	}
	for _, route := range routes {
		if err := app.RegisterRoute(route); err != nil {
			return err
		}
	}
	return nil
}
