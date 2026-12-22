// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: 后台 Worker 入口：Outbox 轮询骨架（M1）
// +----------------------------------------------------------------------
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	auditdomain "github.com/darkerjoe/lioniam/audit/domain"
	auditinfra "github.com/darkerjoe/lioniam/audit/infra"
	auditservice "github.com/darkerjoe/lioniam/audit/service"
	"github.com/darkerjoe/lioniam/platform/config"
	"github.com/darkerjoe/lioniam/platform/database"
	"github.com/darkerjoe/lioniam/platform/logging"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "lioniam-worker:", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	if cfg.DBDSN == "" {
		return fmt.Errorf("LIONIAM_DB_DSN is required for worker")
	}
	logger := logging.New(os.Stderr, cfg.LogLevel, cfg.LogFormat)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	pool, err := database.Open(ctx, cfg.DBDSN, database.Options{
		MaxConns:       cfg.DBMaxConns,
		MinConns:       cfg.DBMinConns,
		ConnectTimeout: cfg.DBConnectTTL,
	})
	if err != nil {
		return err
	}
	defer pool.Close()

	worker := &auditservice.Worker{
		Repository: auditinfra.NewOutboxStore(pool),
		Logger:     logger,
		Interval:   2 * time.Second,
		BatchSize:  20,
		Handler: func(_ context.Context, event auditdomain.OutboxEvent) error {
			logger.Info("outbox event handled (M1 log handler)", "event_id", event.ID, "event_type", event.EventType)
			return nil
		},
	}
	logger.Info("lioniam-worker starting")
	return worker.Run(ctx)
}
