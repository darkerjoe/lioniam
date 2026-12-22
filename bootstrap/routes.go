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
