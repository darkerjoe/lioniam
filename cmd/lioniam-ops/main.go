// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Standalone LionIAM ops/admin HTTP process
// +----------------------------------------------------------------------
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/darkerjoe/liongo/ops/admin"
	applicationinfra "github.com/darkerjoe/lioniam/application/infra"
	auditinfra "github.com/darkerjoe/lioniam/audit/infra"
	"github.com/darkerjoe/lioniam/bootstrap"
	"github.com/darkerjoe/lioniam/platform/config"
	"github.com/darkerjoe/lioniam/platform/httpserver"
	"github.com/darkerjoe/lioniam/platform/logging"
	platformobservability "github.com/darkerjoe/lioniam/platform/observability"
	"github.com/darkerjoe/lioniam/projectionadmin"
	"github.com/darkerjoe/lioniam/shadowadmin"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "lioniam-ops:", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	if strings.TrimSpace(cfg.DBDSN) == "" {
		return fmt.Errorf("LIONIAM_DB_DSN is required for ops/admin")
	}
	if strings.TrimSpace(cfg.OpsAdminAddr) == "" {
		return fmt.Errorf("LIONIAM_OPS_ADMIN_ADDR is required for ops/admin")
	}
	logger := logging.New(os.Stderr, cfg.LogLevel, cfg.LogFormat)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	app, err := bootstrap.New(ctx, cfg, logger)
	if err != nil {
		return err
	}
	defer app.Close()
	if cfg.HistoryReadsShadow() && app.DB != nil {
		if err := applicationinfra.ValidateShadowHistoryReady(ctx, app.DB); err != nil {
			return err
		}
	}
	if app.OAuthSvc == nil || app.Authz == nil {
		return fmt.Errorf("ops/admin requires OAuth and authorization services")
	}
	handler, err := shadowadmin.NewHandler(shadowadmin.NewService(app.DB, app.Metrics), admin.HandlerOptions{
		Authorizer: projectionadmin.NewAuthorizer(app.OAuthSvc, app.Authz),
		Auditor: &platformobservability.AdminAuditor{
			Next: projectionadmin.NewAuditor(auditinfra.NewAuditStore(app.DB)), Metrics: app.Metrics,
		},
		Metrics: app.Metrics.Handler(),
	})
	if err != nil {
		return err
	}
	handler = httpserver.Instrument(handler, httpserver.InstrumentOptions{
		Logger: logger, Metrics: app.Metrics, Service: "ops-admin",
	})
	server := httpserver.New(handler, httpserver.Options{
		Addr: cfg.OpsAdminAddr, TLSCertFile: cfg.OpsAdminTLSCert, TLSKeyFile: cfg.OpsAdminTLSKey,
		AllowedCIDRs: cfg.OpsAdminAllowedCIDRs, ReadTimeout: 15 * time.Second,
		WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second,
	})
	logger.Info("lioniam-ops starting", "addr", cfg.OpsAdminAddr, "tls", cfg.OpsAdminTLSCert != "",
		"allowed_cidrs", cfg.OpsAdminAllowedCIDRs)
	return server.Run(ctx)
}
