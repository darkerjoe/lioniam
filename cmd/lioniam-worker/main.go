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
	"encoding/json"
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
	"github.com/darkerjoe/lioniam/platform/mail"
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

	sender, err := mail.New(mail.Options{
		Backend: cfg.MailBackend, Host: cfg.SMTPHost, Port: cfg.SMTPPort,
		User: cfg.SMTPUser, Password: cfg.SMTPPassword, From: cfg.SMTPFrom, Logger: logger,
	})
	if err != nil {
		return err
	}

	worker := &auditservice.Worker{
		Repository: auditinfra.NewOutboxStore(pool),
		Logger:     logger,
		Interval:   2 * time.Second,
		BatchSize:  20,
		Handler: func(ctx context.Context, event auditdomain.OutboxEvent) error {
			switch event.EventType {
			case auditdomain.EventEmailSend:
				var payload auditdomain.EmailSendPayload
				if err := json.Unmarshal(event.Payload, &payload); err != nil {
					return fmt.Errorf("decode email event: %w", err)
				}
				return sender.Send(ctx, mail.Message{To: payload.To, Subject: payload.Subject, Text: payload.Text})
			default:
				logger.Warn("outbox: unknown event type ignored", "event_id", event.ID, "event_type", event.EventType)
				return nil
			}
		},
	}
	logger.Info("lioniam-worker starting")
	return worker.Run(ctx)
}
