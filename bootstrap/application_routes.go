// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: 应用、凭据、目录与接入申请 Route/Action 注册（M4）
// +----------------------------------------------------------------------
package bootstrap

import (
	"github.com/darkerjoe/liongo"
	"github.com/darkerjoe/liongo/core"
	applicationinterfaces "github.com/darkerjoe/lioniam/application/interfaces"
)

func registerApplicationRoutes(app *liongo.App, api *applicationinterfaces.API) error {
	if api == nil {
		return nil
	}
	actions := map[string]core.DispatchHandler{
		"application.request.create":            api.CreateApplicationRequest,
		"admin.applications.collection":         api.AdminApplicationsCollection,
		"admin.applications.item":               api.AdminApplicationItem,
		"admin.applications.events":             api.AdminApplicationEvents,
		"admin.domain_events":                   api.AdminDomainEvents,
		"admin.applications.disable":            api.AdminDisableApplication,
		"admin.applications.enable":             api.AdminEnableApplication,
		"admin.applications.secrets.collection": api.AdminSecretsCollection,
		"admin.applications.secrets.retire":     api.AdminSecretRetire,
		"admin.applications.secrets.revoke":     api.AdminSecretRevoke,
		"admin.applications.resource_types":     api.AdminResourceTypeCreate,
		"admin.applications.permissions":        api.AdminPermissionCreate,
		"admin.application_requests.collection": api.AdminRequestsCollection,
		"admin.application_requests.events":     api.AdminApplicationRequestEvents,
		"admin.application_requests.approve":    api.AdminRequestApprove,
		"admin.application_requests.reject":     api.AdminRequestReject,
	}
	for name, handler := range actions {
		if err := app.RegisterAction(name, handler); err != nil {
			return err
		}
	}
	routes := []*core.RouteSpec{
		{
			RouteName: "application.request.create", ActionName: "application.request.create",
			Protocols: []string{"http"}, Operations: []string{"POST"}, Target: "/v1/application-requests",
		},
		{
			RouteName: "admin.applications.collection", ActionName: "admin.applications.collection",
			Protocols: []string{"http"}, Operations: []string{"GET", "POST"}, Target: "/v1/admin/applications",
		},
		{
			RouteName: "admin.applications.item", ActionName: "admin.applications.item",
			Protocols: []string{"http"}, Operations: []string{"GET", "PATCH"}, Target: "/v1/admin/applications/{app_id}",
		},
		{
			RouteName: "admin.applications.events", ActionName: "admin.applications.events",
			Protocols: []string{"http"}, Operations: []string{"GET"}, Target: "/v1/admin/applications/{app_id}/events",
		},
		{
			RouteName: "admin.domain_events", ActionName: "admin.domain_events",
			Protocols: []string{"http"}, Operations: []string{"GET"}, Target: "/v1/admin/domain-events",
		},
		{
			RouteName: "admin.applications.disable", ActionName: "admin.applications.disable",
			Protocols: []string{"http"}, Operations: []string{"POST"}, Target: "/v1/admin/applications/{app_id}/disable",
		},
		{
			RouteName: "admin.applications.enable", ActionName: "admin.applications.enable",
			Protocols: []string{"http"}, Operations: []string{"POST"}, Target: "/v1/admin/applications/{app_id}/enable",
		},
		{
			RouteName: "admin.applications.secrets.collection", ActionName: "admin.applications.secrets.collection",
			Protocols: []string{"http"}, Operations: []string{"GET", "POST"}, Target: "/v1/admin/applications/{app_id}/secrets",
		},
		{
			RouteName: "admin.applications.secrets.retire", ActionName: "admin.applications.secrets.retire",
			Protocols: []string{"http"}, Operations: []string{"POST"}, Target: "/v1/admin/applications/{app_id}/secrets/{secret_id}/retire",
		},
		{
			RouteName: "admin.applications.secrets.revoke", ActionName: "admin.applications.secrets.revoke",
			Protocols: []string{"http"}, Operations: []string{"POST"}, Target: "/v1/admin/applications/{app_id}/secrets/{secret_id}/revoke",
		},
		{
			RouteName: "admin.applications.resource_types", ActionName: "admin.applications.resource_types",
			Protocols: []string{"http"}, Operations: []string{"GET", "POST"}, Target: "/v1/admin/applications/{app_id}/resource-types",
		},
		{
			RouteName: "admin.applications.permissions", ActionName: "admin.applications.permissions",
			Protocols: []string{"http"}, Operations: []string{"POST"}, Target: "/v1/admin/applications/{app_id}/permissions",
		},
		{
			RouteName: "admin.application_requests.collection", ActionName: "admin.application_requests.collection",
			Protocols: []string{"http"}, Operations: []string{"GET"}, Target: "/v1/admin/application-requests",
		},
		{
			RouteName: "admin.application_requests.events", ActionName: "admin.application_requests.events",
			Protocols: []string{"http"}, Operations: []string{"GET"}, Target: "/v1/admin/application-requests/{id}/events",
		},
		{
			RouteName: "admin.application_requests.approve", ActionName: "admin.application_requests.approve",
			Protocols: []string{"http"}, Operations: []string{"POST"}, Target: "/v1/admin/application-requests/{id}/approve",
		},
		{
			RouteName: "admin.application_requests.reject", ActionName: "admin.application_requests.reject",
			Protocols: []string{"http"}, Operations: []string{"POST"}, Target: "/v1/admin/application-requests/{id}/reject",
		},
	}
	for _, route := range routes {
		if err := app.RegisterRoute(route); err != nil {
			return err
		}
	}
	return nil
}
