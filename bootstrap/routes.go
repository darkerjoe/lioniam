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
