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
	"strings"
	"syscall"
	"time"

	applicationinfra "github.com/darkerjoe/lioniam/application/infra"
	applicationprojection "github.com/darkerjoe/lioniam/application/projection"
	auditdomain "github.com/darkerjoe/lioniam/audit/domain"
	auditinfra "github.com/darkerjoe/lioniam/audit/infra"
	auditservice "github.com/darkerjoe/lioniam/audit/service"
	"github.com/darkerjoe/lioniam/platform/config"
	"github.com/darkerjoe/lioniam/platform/crypto"
	"github.com/darkerjoe/lioniam/platform/database"
	"github.com/darkerjoe/lioniam/platform/ids"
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
		User: cfg.SMTPUser, Password: cfg.SMTPPassword, From: cfg.SMTPFrom,
		ImplicitTLS: cfg.SMTPImplicitTLS, Logger: logger,
	})
	if err != nil {
		return err
	}
	emailCipher, err := crypto.LoadEmailCipher(cfg.EmailPayloadKey, cfg.Env)
	if err != nil {
		return err
	}

	historyStore := applicationinfra.NewEventHistoryStore(pool)
	applicationProjector := &applicationprojection.HistoryProjector{
		History: historyStore,
	}
	worker := &auditservice.Worker{
		Repository:       auditinfra.NewOutboxStore(pool),
		Logger:           logger,
		Interval:         2 * time.Second,
		BatchSize:        20,
		HistoryRetention: 30 * 24 * time.Hour,
		HistoryCleanup:   historyStore.Cleanup,
		WorkerID:         ids.MustNew(),
		Handler: func(ctx context.Context, event auditdomain.OutboxEvent) error {
			switch event.EventType {
			case auditdomain.EventEmailSend:
				var payload auditdomain.EmailSendPayload
				if err := json.Unmarshal(event.Payload, &payload); err != nil {
					return fmt.Errorf("decode email event: %w", err)
				}
				text := payload.Text
				if payload.TextCiphertext != "" {
					decrypted, err := emailCipher.OpenString(payload.TextCiphertext)
					if err != nil {
						return fmt.Errorf("decrypt email event: %w", err)
					}
					text = decrypted
				}
				return sender.Send(ctx, mail.Message{To: payload.To, Subject: payload.Subject, Text: text})
			default:
				if strings.HasPrefix(event.EventType, "application.") || strings.HasPrefix(event.EventType, "application_request.") || strings.HasPrefix(event.EventType, "user.") || strings.HasPrefix(event.EventType, "tenant.") {
					if err := applicationProjector.Handle(ctx, event); err != nil {
						return fmt.Errorf("project domain event: %w", err)
					}
					return nil
				}
				logger.Warn("outbox: unknown event type ignored", "event_id", event.ID, "event_type", event.EventType)
				return nil
			}
		},
	}
	logger.Info("lioniam-worker starting")
	return worker.Run(ctx)
}
