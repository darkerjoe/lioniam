// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: 用户与注册申请管理 Route/Action 注册（M4）
// +----------------------------------------------------------------------
package bootstrap

import (
	"github.com/darkerjoe/liongo"
	"github.com/darkerjoe/liongo/core"
	identityinterfaces "github.com/darkerjoe/lioniam/identity/interfaces"
)

func registerIdentityAdminRoutes(app *liongo.App, api *identityinterfaces.API) error {
	if api == nil {
		return nil
	}
	actions := map[string]core.DispatchHandler{
		"admin.users.collection":                 api.AdminUsersCollection,
		"admin.users.item":                       api.AdminUserItem,
		"admin.users.disable":                    api.AdminUserDisable,
		"admin.users.enable":                     api.AdminUserEnable,
		"admin.users.delete":                     api.AdminUserDelete,
		"admin.registration_requests.collection": api.AdminRegistrationRequests,
		"admin.registration_requests.item":       api.AdminRegistrationRequestItem,
		"admin.registration_requests.approve":    api.AdminApproveRegistration,
		"admin.registration_requests.reject":     api.AdminRejectRegistration,
		"admin.auth_providers.collection":        api.AdminAuthProvidersCollection,
		"admin.auth_providers.item":              api.AdminAuthProviderItem,
	}
	for name, handler := range actions {
		if err := app.RegisterAction(name, handler); err != nil {
			return err
		}
	}
	routes := []*core.RouteSpec{
		{RouteName: "admin.users.collection", ActionName: "admin.users.collection", Protocols: []string{"http"}, Operations: []string{"GET"}, Target: "/v1/admin/users"},
		{RouteName: "admin.users.item", ActionName: "admin.users.item", Protocols: []string{"http"}, Operations: []string{"GET", "PATCH"}, Target: "/v1/admin/users/{user_id}"},
		{RouteName: "admin.users.disable", ActionName: "admin.users.disable", Protocols: []string{"http"}, Operations: []string{"POST"}, Target: "/v1/admin/users/{user_id}/disable"},
		{RouteName: "admin.users.enable", ActionName: "admin.users.enable", Protocols: []string{"http"}, Operations: []string{"POST"}, Target: "/v1/admin/users/{user_id}/enable"},
		{RouteName: "admin.users.delete", ActionName: "admin.users.delete", Protocols: []string{"http"}, Operations: []string{"POST"}, Target: "/v1/admin/users/{user_id}/delete"},
		{RouteName: "admin.registration_requests.collection", ActionName: "admin.registration_requests.collection", Protocols: []string{"http"}, Operations: []string{"GET"}, Target: "/v1/admin/registration-requests"},
		{RouteName: "admin.registration_requests.item", ActionName: "admin.registration_requests.item", Protocols: []string{"http"}, Operations: []string{"GET"}, Target: "/v1/admin/registration-requests/{request_id}"},
		{RouteName: "admin.registration_requests.approve", ActionName: "admin.registration_requests.approve", Protocols: []string{"http"}, Operations: []string{"POST"}, Target: "/v1/admin/registration-requests/{request_id}/approve"},
		{RouteName: "admin.registration_requests.reject", ActionName: "admin.registration_requests.reject", Protocols: []string{"http"}, Operations: []string{"POST"}, Target: "/v1/admin/registration-requests/{request_id}/reject"},
		{RouteName: "admin.auth_providers.collection", ActionName: "admin.auth_providers.collection", Protocols: []string{"http"}, Operations: []string{"GET", "POST"}, Target: "/v1/admin/auth-providers"},
		{RouteName: "admin.auth_providers.item", ActionName: "admin.auth_providers.item", Protocols: []string{"http"}, Operations: []string{"GET", "PATCH"}, Target: "/v1/admin/auth-providers/{provider_id}"},
	}
	for _, route := range routes {
		if err := app.RegisterRoute(route); err != nil {
			return err
		}
	}
	return nil
}
