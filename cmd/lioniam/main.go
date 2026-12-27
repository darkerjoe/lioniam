// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM HTTP 服务入口（M1 骨架）
// +----------------------------------------------------------------------
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	applicationinfra "github.com/darkerjoe/lioniam/application/infra"
	"github.com/darkerjoe/lioniam/bootstrap"
	"github.com/darkerjoe/lioniam/platform/config"
	"github.com/darkerjoe/lioniam/platform/httpserver"
	"github.com/darkerjoe/lioniam/platform/logging"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "lioniam:", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.Load()
	if err != nil {
		return err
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

	server := httpserver.New(app.Handler, httpserver.Options{
		Addr:         cfg.HTTPAddr,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  60 * time.Second,
	})
	logger.Info("lioniam starting", "addr", cfg.HTTPAddr, "env", cfg.Env, "issuer", cfg.PublicURL)
	return server.Run(ctx)
}
