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
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/darkerjoe/liongo/ddd/infrastructure/projection"
	"golang.org/x/sync/errgroup"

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

	historyMode := cfg.HistoryMode
	if historyMode != "" && historyMode != config.HistoryModeLegacy {
		if err := applicationinfra.ValidateShadowHistoryReady(ctx, pool); err != nil {
			return err
		}
	}
	legacyHistory := historyMode == "" || historyMode == config.HistoryModeLegacy ||
		historyMode == config.HistoryModeDual || historyMode == config.HistoryModeShadow
	historyStore := applicationinfra.NewEventHistoryStore(pool)
	applicationProjector := &applicationprojection.HistoryProjector{
		History: historyStore,
	}
	var shadowStore *applicationinfra.ShadowHistoryStore
	var shadowCheckpoints *applicationinfra.ShadowCheckpoints
	historyCleanup := func(ctx context.Context, before time.Time) (int64, error) {
		total := int64(0)
		if legacyHistory {
			deleted, err := historyStore.Cleanup(ctx, before)
			if err != nil {
				return total, err
			}
			total += deleted
		}
		if shadowStore != nil {
			deleted, err := shadowStore.Cleanup(ctx, before)
			if err != nil {
				return total, err
			}
			total += deleted
		}
		return total, nil
	}
	outboxRepository := auditinfra.NewOutboxStore(pool)
	var workerRepository auditdomain.OutboxRepository = outboxRepository
	if historyMode != "" && historyMode != config.HistoryModeLegacy {
		workerRepository = auditinfra.NewCheckpointOutboxRepository(outboxRepository, applicationprojection.ShadowHistoryProjectionName)
	}
	worker := &auditservice.Worker{
		Repository:       workerRepository,
		Logger:           logger,
		Interval:         2 * time.Second,
		BatchSize:        20,
		HistoryRetention: 30 * 24 * time.Hour,
		HistoryCleanup:   historyCleanup,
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
					if !legacyHistory {
						return nil
					}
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

	var liongoProjector *projection.Projector
	if historyMode != "" && historyMode != config.HistoryModeLegacy {
		shadowStore = applicationinfra.NewShadowHistoryStore(pool)
		shadowCheckpoints = applicationinfra.NewShadowCheckpoints(pool)
		var err error
		liongoProjector, err = projection.NewProjector(projection.Options{
			Store:        auditinfra.NewLiveOutboxEventStore(pool),
			Projection:   applicationprojection.NewPersistentShadowHistoryProjection(shadowStore),
			Checkpoints:  shadowCheckpoints,
			BatchSize:    100,
			PollInterval: 2 * time.Second,
			LeaseTTL:     30 * time.Second,
		})
		if err != nil {
			return err
		}
	}
	logger.Info("lioniam-worker starting", "history_mode", historyMode)
	if liongoProjector == nil {
		return worker.Run(ctx)
	}
	group, groupCtx := errgroup.WithContext(ctx)
	group.Go(func() error { return worker.Run(groupCtx) })
	group.Go(func() error { return liongoProjector.Run(groupCtx) })
	err = group.Wait()
	if errors.Is(err, context.Canceled) && ctx.Err() != nil {
		return nil
	}
	return err
}
