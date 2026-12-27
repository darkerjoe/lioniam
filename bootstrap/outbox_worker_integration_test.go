// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM bootstrap/outbox_worker_integration_test
// +----------------------------------------------------------------------
package bootstrap

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	applicationdomain "github.com/darkerjoe/lioniam/application/domain"
	applicationinfra "github.com/darkerjoe/lioniam/application/infra"
	auditdomain "github.com/darkerjoe/lioniam/audit/domain"
	auditinfra "github.com/darkerjoe/lioniam/audit/infra"
	auditservice "github.com/darkerjoe/lioniam/audit/service"
	"github.com/darkerjoe/lioniam/platform/config"
	"github.com/darkerjoe/lioniam/platform/ids"
)

func TestOutboxWorkerRetryIntegration(t *testing.T) {
	dsn := os.Getenv("LIONIAM_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("LIONIAM_TEST_DB_DSN is not set")
	}
	keyPath := writeTestSigningKey(t)
	cfg := config.Config{
		Env: "development", HTTPAddr: "127.0.0.1:0", PublicURL: "http://issuer.test",
		APIAudience: "lioniam-api", AuthUIBaseURL: "http://127.0.0.1:5182/auth",
		DBDSN: dsn, DBMaxConns: 10, DBConnectTTL: 5 * time.Second,
		CookieSecure: false, SessionIdleTTL: 30 * time.Minute, SessionAbsoluteTTL: 12 * time.Hour,
		AuthCodeTTL: time.Minute, AccessTokenTTL: 10 * time.Minute, RefreshTokenTTL: 24 * time.Hour,
		SigningKeyProvider: "file", SigningKeyFile: keyPath, SigningKeyKID: "outbox-retry", SigningKeyAlg: "RS256",
		AppSecretPepper:  "test-pepper",
		LoginMaxFailures: 5, LoginWindow: 15 * time.Minute,
		RegisterMaxAttempts: 5, RegisterWindow: 15 * time.Minute,
		ResetMaxAttempts: 5, ResetWindow: 15 * time.Minute,
		InvitationMaxAttempts: 20, InvitationWindow: 15 * time.Minute,
	}
	ctx := context.Background()
	app, err := New(ctx, cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("bootstrap.New: %v", err)
	}
	defer app.Close()

	id := ids.MustNew()
	t.Cleanup(func() {
		_, _ = app.DB.Exec(context.Background(), `DELETE FROM outbox_events WHERE id = $1::uuid`, id)
	})
	store := auditinfra.NewOutboxStore(app.DB)
	payload, _ := json.Marshal(auditdomain.EmailSendPayload{To: []string{"retry@example.com"}, Subject: "SMTP retry"})
	if err := store.Enqueue(ctx, auditdomain.OutboxEvent{
		ID: id, EventType: auditdomain.EventEmailSend, AggregateType: "test", AggregateID: id, Payload: payload,
		AvailableAt: time.Now().UTC().Add(-time.Hour),
	}); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}

	worker := &auditservice.Worker{
		Repository: store,
		BatchSize:  1,
		Handler: func(context.Context, auditdomain.OutboxEvent) error {
			return errors.New("smtp unavailable")
		},
	}
	if handled := worker.ProcessOnce(ctx); handled != 0 {
		t.Fatalf("failed delivery handled = %d, want 0", handled)
	}

	var attempts int
	var lastError string
	var publishedAt *time.Time
	if err := app.DB.QueryRow(ctx, `SELECT attempts, COALESCE(last_error, ''), published_at FROM outbox_events WHERE id = $1::uuid`, id).
		Scan(&attempts, &lastError, &publishedAt); err != nil {
		t.Fatalf("query failed event: %v", err)
	}
	if attempts != 1 || !strings.Contains(lastError, "smtp unavailable") || publishedAt != nil {
		t.Fatalf("failed event state attempts=%d last_error=%q published=%v", attempts, lastError, publishedAt)
	}
	pending, err := store.FetchPending(ctx, 100)
	if err != nil {
		t.Fatalf("FetchPending after failure: %v", err)
	}
	for _, event := range pending {
		if event.ID == id {
			t.Fatal("failed event should not be available before its retry time")
		}
	}

	// 模拟退避时间已到；这是唯一手工改时间的步骤，用于让测试在秒级完成。
	if _, err := app.DB.Exec(ctx, `UPDATE outbox_events SET available_at = now() - interval '1 hour' WHERE id = $1::uuid`, id); err != nil {
		t.Fatalf("make event due: %v", err)
	}
	worker.Handler = func(context.Context, auditdomain.OutboxEvent) error { return nil }
	if handled := worker.ProcessOnce(ctx); handled != 1 {
		t.Fatalf("successful retry handled = %d, want 1", handled)
	}
	if err := app.DB.QueryRow(ctx, `SELECT attempts, published_at FROM outbox_events WHERE id = $1::uuid`, id).
		Scan(&attempts, &publishedAt); err != nil {
		t.Fatalf("query published event: %v", err)
	}
	if attempts != 1 || publishedAt == nil {
		t.Fatalf("published event state attempts=%d published=%v", attempts, publishedAt)
	}

	claimID := ids.MustNew()
	t.Cleanup(func() {
		_, _ = app.DB.Exec(context.Background(), `DELETE FROM outbox_events WHERE id = $1::uuid`, claimID)
	})
	if err := store.Enqueue(ctx, auditdomain.OutboxEvent{
		ID: claimID, EventType: auditdomain.EventEmailSend, AggregateType: "test", AggregateID: claimID, Payload: payload,
		AvailableAt: time.Now().UTC().Add(-2 * time.Hour),
	}); err != nil {
		t.Fatalf("Enqueue claim event: %v", err)
	}
	first, err := store.ClaimPending(ctx, "worker-a", 1, time.Minute)
	if err != nil {
		t.Fatalf("ClaimPending worker-a: %v", err)
	}
	foundFirst := false
	for _, event := range first {
		if event.ID == claimID {
			foundFirst = true
		}
	}
	if !foundFirst {
		t.Fatal("worker-a did not claim the due event")
	}
	second, err := store.ClaimPending(ctx, "worker-b", 1, time.Minute)
	if err != nil {
		t.Fatalf("ClaimPending worker-b: %v", err)
	}
	for _, event := range second {
		if event.ID == claimID {
			t.Fatal("worker-b claimed an event held by worker-a")
		}
	}
	if _, err := app.DB.Exec(ctx, `UPDATE outbox_events SET claimed_until = now() - interval '1 second' WHERE id = $1::uuid`, claimID); err != nil {
		t.Fatalf("expire claim lease: %v", err)
	}
	reclaimed, err := store.ClaimPending(ctx, "worker-b", 1, time.Minute)
	if err != nil {
		t.Fatalf("ClaimPending expired lease: %v", err)
	}
	foundReclaimed := false
	for _, event := range reclaimed {
		if event.ID == claimID {
			foundReclaimed = true
		}
	}
	if !foundReclaimed {
		t.Fatal("worker-b did not reclaim the expired lease")
	}
	stats, err := store.Stats(ctx)
	if err != nil {
		t.Fatalf("Stats: %v", err)
	}
	if stats.Claimed < 1 {
		t.Fatalf("claimed stats = %+v, want at least one claimed event", stats)
	}
	if err := store.MarkPublished(ctx, claimID, "worker-b"); err != nil {
		t.Fatalf("MarkPublished claimed event: %v", err)
	}

	cleanupID := ids.MustNew()
	t.Cleanup(func() {
		_, _ = app.DB.Exec(context.Background(), `DELETE FROM outbox_events WHERE id = $1::uuid`, cleanupID)
	})
	if err := store.Enqueue(ctx, auditdomain.OutboxEvent{
		ID: cleanupID, EventType: auditdomain.EventEmailSend, AggregateType: "test", AggregateID: cleanupID, Payload: payload,
		AvailableAt: time.Now().UTC().Add(-3 * time.Hour),
	}); err != nil {
		t.Fatalf("Enqueue cleanup event: %v", err)
	}
	cleanupEvents, err := store.ClaimPending(ctx, "worker-cleanup", 1, time.Minute)
	if err != nil {
		t.Fatalf("Claim cleanup event: %v", err)
	}
	foundCleanup := false
	for _, event := range cleanupEvents {
		if event.ID == cleanupID {
			foundCleanup = true
		}
	}
	if !foundCleanup {
		t.Fatal("worker-cleanup did not claim the cleanup event")
	}
	if err := store.MarkPublished(ctx, cleanupID, "worker-cleanup"); err != nil {
		t.Fatalf("MarkPublished cleanup event: %v", err)
	}
	if _, err := app.DB.Exec(ctx, `UPDATE outbox_events SET published_at = now() - interval '2 hours' WHERE id = $1::uuid`, cleanupID); err != nil {
		t.Fatalf("age cleanup event: %v", err)
	}
	worker.Retention = time.Hour
	if _, err := worker.CleanupOnce(ctx); err != nil {
		t.Fatalf("CleanupOnce: %v", err)
	}
	var cleanupExists bool
	if err := app.DB.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM outbox_events WHERE id = $1::uuid)`, cleanupID).Scan(&cleanupExists); err != nil {
		t.Fatalf("query cleaned event: %v", err)
	}
	if cleanupExists {
		t.Fatal("published event older than retention was not cleaned")
	}

	historyID := ids.MustNew()
	historyAggregateID := ids.MustNew()
	t.Cleanup(func() {
		_, _ = app.DB.Exec(context.Background(), `DELETE FROM domain_event_history WHERE event_id = $1::uuid`, historyID)
	})
	historyStore := applicationinfra.NewEventHistoryStore(app.DB)
	if err := historyStore.Record(ctx, applicationdomain.EventHistoryRecord{
		EventID: historyID, AggregateType: "test", AggregateID: historyAggregateID,
		EventType: "test.old", Payload: json.RawMessage(`{}`), OccurredAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("record history event: %v", err)
	}
	if _, err := app.DB.Exec(ctx, `UPDATE domain_event_history SET occurred_at = now() - interval '2 hours' WHERE event_id = $1::uuid`, historyID); err != nil {
		t.Fatalf("age history event: %v", err)
	}
	worker.HistoryRetention = time.Hour
	worker.HistoryCleanup = historyStore.Cleanup
	if _, err := worker.CleanupOnce(ctx); err != nil {
		t.Fatalf("CleanupOnce history: %v", err)
	}
	var historyExists bool
	if err := app.DB.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM domain_event_history WHERE event_id = $1::uuid)`, historyID).Scan(&historyExists); err != nil {
		t.Fatalf("query cleaned history event: %v", err)
	}
	if historyExists {
		t.Fatal("history event older than retention was not cleaned")
	}
}
