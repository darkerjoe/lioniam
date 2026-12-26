// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: 显式 REST/基础设施 Route/Action 注册（M1）
// +----------------------------------------------------------------------
package bootstrap

import (
	"context"
	"net/http"
	"time"

	"github.com/darkerjoe/liongo"
	"github.com/darkerjoe/liongo/core"
	auditinterfaces "github.com/darkerjoe/lioniam/audit/interfaces"
	authzinterfaces "github.com/darkerjoe/lioniam/authz/interfaces"
	"github.com/darkerjoe/lioniam/platform/response"
	"github.com/jackc/pgx/v5/pgxpool"
)

func registerRoutes(app *liongo.App, pool *pgxpool.Pool) error {
	if err := app.RegisterAction("health.live", func(context.Context, core.Invocation) (core.Reply, error) {
		return response.Raw(http.StatusOK, map[string]any{"status": "ok"}), nil
	}); err != nil {
		return err
	}
	if err := app.RegisterAction("health.ready", func(ctx context.Context, _ core.Invocation) (core.Reply, error) {
		if pool == nil {
			return response.Raw(http.StatusServiceUnavailable, map[string]any{
				"status": "unavailable",
				"checks": map[string]string{"database": "not_configured"},
			}), nil
		}
		pingCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		if err := pool.Ping(pingCtx); err != nil {
			return response.Raw(http.StatusServiceUnavailable, map[string]any{
				"status": "unavailable",
				"checks": map[string]string{"database": "unreachable"},
			}), nil
		}
		return response.Raw(http.StatusOK, map[string]any{
			"status": "ok",
			"checks": map[string]string{"database": "ok"},
		}), nil
	}); err != nil {
		return err
	}

	routes := []*core.RouteSpec{
		{
			RouteName:  "health.live",
			ActionName: "health.live",
			Protocols:  []string{"http"},
			Operations: []string{"GET"},
			Target:     "/healthz",
		},
		{
			RouteName:  "health.ready",
			ActionName: "health.ready",
			Protocols:  []string{"http"},
			Operations: []string{"GET"},
			Target:     "/readyz",
		},
	}
	for _, route := range routes {
		if err := app.RegisterRoute(route); err != nil {
			return err
		}
	}
	return nil
}

func registerRuntimeRoutes(app *liongo.App, api *authzinterfaces.API) error {
	if api == nil {
		return nil
	}
	actions := map[string]core.DispatchHandler{
		"principals.resolve":    api.Resolve,
		"authz.authorize":       api.Authorize,
		"authz.authorize.batch": api.AuthorizeBatch,
		"authz.revision":        api.Revision,
		"grants.collection":     api.GrantsCollection,
		"grants.delete":         api.DeleteGrant,
	}
	for name, handler := range actions {
		if err := app.RegisterAction(name, handler); err != nil {
			return err
		}
	}
	routes := []*core.RouteSpec{
		{
			RouteName: "runtime.principal.resolve", ActionName: "principals.resolve",
			Protocols: []string{"http"}, Operations: []string{"POST"}, Target: "/v1/principals/resolve",
		},
		{
			RouteName: "runtime.authz.authorize", ActionName: "authz.authorize",
			Protocols: []string{"http"}, Operations: []string{"POST"}, Target: "/v1/authz/authorize",
		},
		{
			RouteName: "runtime.authz.authorize.batch", ActionName: "authz.authorize.batch",
			Protocols: []string{"http"}, Operations: []string{"POST"}, Target: "/v1/authz/authorize:batch",
		},
		{
			RouteName: "runtime.authz.revision", ActionName: "authz.revision",
			Protocols: []string{"http"}, Operations: []string{"GET"}, Target: "/v1/authz/revision",
		},
		{
			RouteName: "runtime.grants.collection", ActionName: "grants.collection",
			Protocols: []string{"http"}, Operations: []string{"GET", "POST"}, Target: "/v1/grants",
		},
		{
			RouteName: "runtime.grants.delete", ActionName: "grants.delete",
			Protocols: []string{"http"}, Operations: []string{"DELETE"}, Target: "/v1/grants/{grant_id}",
		},
	}
	for _, route := range routes {
		if err := app.RegisterRoute(route); err != nil {
			return err
		}
	}
	return nil
}

func registerAdminRoutes(app *liongo.App, api *authzinterfaces.API) error {
	if api == nil {
		return nil
	}
	actions := map[string]core.DispatchHandler{
		"admin.me":                         api.AdminMe,
		"admin.roles.collection":           api.AdminRolesCollection,
		"admin.roles.item":                 api.AdminRoleItem,
		"admin.roles.permissions":          api.AdminRolePermissions,
		"admin.role_bindings.collection":   api.AdminBindingsCollection,
		"admin.role_bindings.item":         api.AdminBindingItem,
		"admin.grants.collection":          api.AdminGrantsCollection,
		"admin.grants.item":                api.AdminGrantItem,
		"admin.platform_admins.collection": api.AdminPlatformAdminsCollection,
		"admin.platform_admins.item":       api.AdminPlatformAdminItem,
		"admin.permissions.collection":     api.AdminPermissionsCollection,
	}
	for name, handler := range actions {
		if err := app.RegisterAction(name, handler); err != nil {
			return err
		}
	}
	routes := []*core.RouteSpec{
		{RouteName: "admin.me", ActionName: "admin.me", Protocols: []string{"http"}, Operations: []string{"GET"}, Target: "/v1/admin/me"},
		{
			RouteName: "admin.roles.collection", ActionName: "admin.roles.collection",
			Protocols: []string{"http"}, Operations: []string{"GET", "POST"}, Target: "/v1/admin/tenants/{tenant_id}/roles",
		},
		{
			RouteName: "admin.roles.item", ActionName: "admin.roles.item",
			Protocols: []string{"http"}, Operations: []string{"GET", "PATCH", "DELETE"}, Target: "/v1/admin/tenants/{tenant_id}/roles/{role_id}",
		},
		{
			RouteName: "admin.roles.permissions", ActionName: "admin.roles.permissions",
			Protocols: []string{"http"}, Operations: []string{"PUT"}, Target: "/v1/admin/tenants/{tenant_id}/roles/{role_id}/permissions",
		},
		{
			RouteName: "admin.role_bindings.collection", ActionName: "admin.role_bindings.collection",
			Protocols: []string{"http"}, Operations: []string{"GET", "POST"}, Target: "/v1/admin/tenants/{tenant_id}/role-bindings",
		},
		{
			RouteName: "admin.role_bindings.item", ActionName: "admin.role_bindings.item",
			Protocols: []string{"http"}, Operations: []string{"DELETE"}, Target: "/v1/admin/tenants/{tenant_id}/role-bindings/{binding_id}",
		},
		{
			RouteName: "admin.grants.collection", ActionName: "admin.grants.collection",
			Protocols: []string{"http"}, Operations: []string{"GET", "POST"}, Target: "/v1/admin/tenants/{tenant_id}/grants",
		},
		{
			RouteName: "admin.grants.item", ActionName: "admin.grants.item",
			Protocols: []string{"http"}, Operations: []string{"DELETE"}, Target: "/v1/admin/tenants/{tenant_id}/grants/{grant_id}",
		},
		{
			RouteName: "admin.platform_admins.collection", ActionName: "admin.platform_admins.collection",
			Protocols: []string{"http"}, Operations: []string{"GET", "POST"}, Target: "/v1/admin/platform-admins",
		},
		{
			RouteName: "admin.platform_admins.item", ActionName: "admin.platform_admins.item",
			Protocols: []string{"http"}, Operations: []string{"DELETE"}, Target: "/v1/admin/platform-admins/{user_id}",
		},
		{
			RouteName: "admin.permissions.collection", ActionName: "admin.permissions.collection",
			Protocols: []string{"http"}, Operations: []string{"GET"}, Target: "/v1/admin/permissions",
		},
	}
	for _, route := range routes {
		if err := app.RegisterRoute(route); err != nil {
			return err
		}
	}
	return nil
}

func registerAuditRoutes(app *liongo.App, api *auditinterfaces.API) error {
	if api == nil {
		return nil
	}
	if err := app.RegisterAction("admin.audit_events", api.AdminAuditEvents); err != nil {
		return err
	}
	if err := app.RegisterAction("internal.audit_events", api.IngestAuditEvent); err != nil {
		return err
	}
	if err := app.RegisterRoute(&core.RouteSpec{
		RouteName: "admin.audit_events", ActionName: "admin.audit_events",
		Protocols: []string{"http"}, Operations: []string{"GET"}, Target: "/v1/admin/audit-events",
	}); err != nil {
		return err
	}
	return app.RegisterRoute(&core.RouteSpec{
		RouteName: "internal.audit_events", ActionName: "internal.audit_events",
		Protocols: []string{"http"}, Operations: []string{"POST"}, Target: "/v1/internal/audit-events",
	})
}
