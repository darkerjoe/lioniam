// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Audit PostgreSQL and outbox adapter coverage tests
// +----------------------------------------------------------------------
package infra

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/darkerjoe/liongo/ddd/application/dto"
	"github.com/darkerjoe/liongo/ddd/infrastructure/dao"
	auditdomain "github.com/darkerjoe/lioniam/audit/domain"
	"github.com/darkerjoe/lioniam/platform/database"
	"github.com/darkerjoe/lioniam/platform/ids"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func openAuditCoveragePool(t *testing.T, ctx context.Context) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv("LIONIAM_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("LIONIAM_TEST_DB_DSN is not set")
	}
	pool, err := database.Open(ctx, dsn, database.Options{ConnectTimeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	t.Cleanup(func() { pool.Close() })
	return pool
}

func TestAuditStoreAndDAOCoverage(t *testing.T) {
	ctx := context.Background()
	pool := openAuditCoveragePool(t, ctx)
	now := time.Now().UTC().Truncate(time.Second)
	store := NewAuditStore(pool)
	event := auditdomain.AuditEvent{
		ID: ids.MustNew(), OccurredAt: now, ActorType: "user", ActorID: "user-" + ids.MustNew(),
		ActorIP: "127.0.0.1", Action: "audit.coverage", TargetType: "test", TargetID: "target-1",
		Result: "success", Reason: "coverage", RequestID: ids.MustNew(), Metadata: []byte(`{"ok":true}`),
	}
	if err := store.Record(ctx, event); err != nil {
		t.Fatalf("record audit event: %v", err)
	}
	if err := store.Record(ctx, auditdomain.AuditEvent{
		ID: ids.MustNew(), OccurredAt: now, ActorType: "system", Action: "audit.default", Result: "success",
	}); err != nil {
		t.Fatalf("record default audit event: %v", err)
	}
	if got, err := store.Get(ctx, event.ID); err != nil || got.Action != event.Action || got.RequestID != event.RequestID || len(got.Metadata) == 0 {
		t.Fatalf("get audit event = %+v, %v", got, err)
	}
	if _, err := store.Get(ctx, ids.MustNew()); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("missing audit event err = %v, want pgx.ErrNoRows", err)
	}
	if events, total, err := store.List(ctx, auditdomain.AuditFilter{}); err != nil || total < 1 || len(events) == 0 {
		t.Fatalf("list audit events total=%d len=%d err=%v", total, len(events), err)
	}
	from := now.Add(-time.Hour)
	to := now.Add(time.Hour)
	if events, total, err := store.List(ctx, auditdomain.AuditFilter{
		ActorType: "user", ActorID: event.ActorID, Action: event.Action, From: &from, To: &to, Limit: 10, Offset: 0,
	}); err != nil || total != 1 || len(events) != 1 {
		t.Fatalf("filtered audit events total=%d len=%d err=%v", total, len(events), err)
	}

	auditDAO := NewAuditDAO(store)
	if got, err := auditDAO.Find(ctx, event.ID); err != nil || got.ID != event.ID || got.Action != event.Action {
		t.Fatalf("audit DAO find = %+v, %v", got, err)
	}
	if _, err := auditDAO.Find(ctx, ids.MustNew()); !errors.Is(err, dao.ErrNotFound) {
		t.Fatalf("missing audit DAO find err = %v", err)
	}
	result, err := auditDAO.List(ctx, dao.Query{
		Filters: map[string]any{
			"actor_type": "user", "actor_id": event.ActorID, "action": event.Action,
			"from": from, "to": &to, "tenant_id": "", "ignored": 1,
		},
		Page: dto.PageRequest{Page: 1, PageSize: 5},
	})
	if err != nil || result.Total != 1 || len(result.Items) != 1 || result.Page != 1 || result.PageSize != 5 {
		t.Fatalf("audit DAO list = %+v, %v", result, err)
	}
	if _, err := (&AuditDAO{}).Find(ctx, event.ID); err == nil {
		t.Fatal("nil audit DAO store must fail")
	}
	if _, err := (&AuditDAO{}).List(ctx, dao.Query{}); err == nil {
		t.Fatal("nil audit DAO list must fail")
	}
	if _, ok := timeValue("not-a-time"); ok {
		t.Fatal("string is not a time value")
	}
	if _, ok := timeValue((*time.Time)(nil)); ok {
		t.Fatal("nil time pointer must not be a value")
	}
	if value, ok := timeValue(&to); !ok || !value.Equal(to) {
		t.Fatalf("time pointer conversion = %v, %v", value, ok)
	}
}

func TestOutboxStoreCoverage(t *testing.T) {
	ctx := context.Background()
	pool := openAuditCoveragePool(t, ctx)
	now := time.Now().UTC().Truncate(time.Second)
	store := NewOutboxStore(pool)
	firstID := ids.MustNew()
	secondID := ids.MustNew()
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM outbox_events WHERE id IN ($1::uuid, $2::uuid)`, firstID, secondID)
	})
	if err := store.Enqueue(ctx, auditdomain.OutboxEvent{}); err == nil {
		t.Fatal("enqueue without id must fail")
	}
	if err := store.Enqueue(ctx, auditdomain.OutboxEvent{
		ID: firstID, EventType: "audit.coverage", AggregateType: "coverage", AggregateID: ids.MustNew(),
		Payload: []byte(`{"ok":true}`), AvailableAt: now.Add(-time.Minute),
	}); err != nil {
		t.Fatalf("enqueue first event: %v", err)
	}
	if err := store.Enqueue(ctx, auditdomain.OutboxEvent{
		ID: secondID, EventType: "audit.second", AggregateType: "coverage", AggregateID: ids.MustNew(),
	}); err != nil {
		t.Fatalf("enqueue second event: %v", err)
	}
	pending, err := store.FetchPending(ctx, 50)
	if err != nil || len(pending) == 0 {
		t.Fatalf("fetch pending = %d, %v", len(pending), err)
	}
	if _, err := store.ClaimPending(ctx, "", 10, time.Minute); err == nil {
		t.Fatal("claim without worker id must fail")
	}
	if _, err := store.ClaimPending(ctx, "audit-coverage-worker", 500, time.Minute); err != nil {
		t.Fatalf("claim pending: %v", err)
	}
	if _, err := database.Conn(ctx, pool).Exec(ctx, `UPDATE outbox_events
		SET claimed_by = 'audit-coverage-worker', claimed_until = now() + interval '1 minute'
		WHERE id IN ($1::uuid, $2::uuid)`, firstID, secondID); err != nil {
		t.Fatalf("claim coverage events: %v", err)
	}
	stats, err := store.Stats(ctx)
	if err != nil || stats.Pending < 1 {
		t.Fatalf("outbox stats = %+v, %v", stats, err)
	}
	if err := store.MarkPublished(ctx, firstID, "audit-coverage-worker"); err != nil {
		t.Fatalf("mark published: %v", err)
	}
	if err := store.MarkFailed(ctx, secondID, "audit-coverage-worker", errors.New("handler failed")); err != nil {
		t.Fatalf("mark failed: %v", err)
	}
	var published bool
	if err := database.Conn(ctx, pool).QueryRow(ctx, `SELECT published_at IS NOT NULL FROM outbox_events WHERE id = $1::uuid`, firstID).Scan(&published); err != nil || !published {
		t.Fatalf("published flag = %v, %v", published, err)
	}
	var attempts int
	var lastError string
	if err := database.Conn(ctx, pool).QueryRow(ctx, `SELECT attempts, COALESCE(last_error, '') FROM outbox_events WHERE id = $1::uuid`, secondID).Scan(&attempts, &lastError); err != nil {
		t.Fatalf("read failed event: %v", err)
	}
	if attempts != 1 || lastError == "" {
		t.Fatalf("failed event attempts=%d last_error=%q", attempts, lastError)
	}
	if deleted, err := store.CleanupPublished(ctx, time.Unix(0, 0).UTC()); err != nil || deleted != 0 {
		t.Fatalf("cleanup old published = %d, %v", deleted, err)
	}
	if repo := NewCheckpointOutboxRepository(store, "audit-coverage"); repo == nil {
		t.Fatal("checkpoint outbox repository must not be nil")
	}
	if deleted, err := NewCheckpointOutboxRepository(store, "audit-coverage").CleanupPublished(ctx, time.Unix(0, 0).UTC()); err != nil || deleted != 0 {
		t.Fatalf("checkpoint cleanup old = %d, %v", deleted, err)
	}
	if deleted, err := NewCheckpointOutboxRepository(nil, "audit-coverage").CleanupPublished(ctx, time.Unix(0, 0).UTC()); err != nil || deleted != 0 {
		t.Fatalf("nil checkpoint cleanup = %d, %v", deleted, err)
	}
	var nilStore *OutboxStore
	if pending, err := nilStore.FetchPending(ctx, 10); err != nil || pending != nil {
		t.Fatalf("nil fetch pending = %+v, %v", pending, err)
	}
	if stats, err := nilStore.Stats(ctx); err != nil || stats.Pending != 0 {
		t.Fatalf("nil stats = %+v, %v", stats, err)
	}
}

func TestOutboxEventStoreInMemoryCoverage(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	aggregateID := ids.MustNew()
	events := []auditdomain.OutboxEvent{
		{
			ID: ids.MustNew(), EventType: "user.created", AggregateType: "user", AggregateID: aggregateID,
			Payload: []byte(`{"n":1}`), CreatedAt: now, AvailableAt: now.Add(time.Minute),
		},
		{
			ID: ids.MustNew(), EventType: "user.updated", AggregateType: "user", AggregateID: aggregateID,
			Payload: []byte(`{"n":2}`), CreatedAt: now.Add(-time.Minute), AvailableAt: now.Add(-time.Minute),
		},
	}
	store, err := NewOutboxEventStoreFromEvents(events)
	if err != nil {
		t.Fatalf("NewOutboxEventStoreFromEvents: %v", err)
	}
	records, err := store.Read(ctx, 0, 10)
	if err != nil || len(records) != 2 {
		t.Fatalf("read records = %d, %v", len(records), err)
	}
	if records[0].Envelope.Type != "user.updated" || records[1].Envelope.Type != "user.created" {
		t.Fatalf("records are not ordered by time: %+v", records)
	}
	if version, err := store.CurrentVersion(ctx, records[0].Stream); err != nil || version != 2 {
		t.Fatalf("current version = %d, %v", version, err)
	}
	if streamRecords, err := store.ReadStream(ctx, records[0].Stream, 0, 10); err != nil || len(streamRecords) != 2 {
		t.Fatalf("read stream = %d, %v", len(streamRecords), err)
	}
	if _, err := store.Append(ctx, nil, "stream", 0, nil); !errors.Is(err, ErrOutboxReadOnly) {
		t.Fatalf("append err = %v, want ErrOutboxReadOnly", err)
	}
	if _, err := store.Read(ctx, -1, 10); err == nil {
		t.Fatal("negative read cursor must fail")
	}
	if _, err := store.Read(ctx, 0, 0); err == nil {
		t.Fatal("zero read limit must fail")
	}
	if _, err := store.ReadStream(ctx, records[0].Stream, -1, 10); err == nil {
		t.Fatal("negative stream cursor must fail")
	}
	if _, err := store.ReadStream(ctx, records[0].Stream, 0, 0); err == nil {
		t.Fatal("zero stream limit must fail")
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := store.Read(cancelled, 0, 10); err == nil {
		t.Fatal("cancelled context must fail")
	}
	if _, err := store.ReadStream(cancelled, records[0].Stream, 0, 10); err == nil {
		t.Fatal("cancelled stream context must fail")
	}
	var nilStore *OutboxEventStore
	if _, err := nilStore.Read(ctx, 0, 10); err == nil {
		t.Fatal("nil store read must fail")
	}
	if _, err := nilStore.CurrentVersion(ctx, "stream"); err == nil {
		t.Fatal("nil store version must fail")
	}
	if err := nilStore.LoadSnapshot(ctx); err == nil {
		t.Fatal("nil store load must fail")
	}
	if err := (&OutboxEventStore{}).LoadSnapshot(ctx); err == nil {
		t.Fatal("store without pool must fail")
	}
	sequential, err := NewOutboxEventStoreFromEvents([]auditdomain.OutboxEvent{
		{ID: "019b0000-0000-7000-8000-000000005002", Sequence: 2, EventType: "user.created", AggregateType: "user", AggregateID: aggregateID, Payload: []byte(`{}`), AvailableAt: now},
		{ID: "019b0000-0000-7000-8000-000000005001", Sequence: 1, EventType: "user.created", AggregateType: "user", AggregateID: aggregateID, Payload: []byte(`{}`), AvailableAt: now},
	})
	if err != nil {
		t.Fatalf("sequential outbox snapshot: %v", err)
	}
	sequentialRecords, err := sequential.Read(ctx, 0, 10)
	if err != nil || len(sequentialRecords) != 2 || sequentialRecords[0].Position != 1 || sequentialRecords[1].Position != 2 {
		t.Fatalf("sequential records = %+v, %v", sequentialRecords, err)
	}
	if _, err := NewOutboxEventStoreFromEvents([]auditdomain.OutboxEvent{{}}); err == nil {
		t.Fatal("invalid snapshot event must fail")
	}
}

func TestLiveOutboxEventStoreCoverage(t *testing.T) {
	ctx := context.Background()
	pool := openAuditCoveragePool(t, ctx)
	now := time.Now().UTC().Truncate(time.Second)
	eventID := ids.MustNew()
	aggregateID := ids.MustNew()
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM outbox_events WHERE id = $1::uuid`, eventID)
	})
	if err := NewOutboxStore(pool).Enqueue(ctx, auditdomain.OutboxEvent{
		ID: eventID, EventType: "audit.live", AggregateType: "coverage", AggregateID: aggregateID,
		Payload: []byte(`{"ok":true}`), AvailableAt: now,
	}); err != nil {
		t.Fatalf("enqueue live event: %v", err)
	}
	var sequence int64
	if err := database.Conn(ctx, pool).QueryRow(ctx, `SELECT sequence FROM outbox_events WHERE id = $1::uuid`, eventID).Scan(&sequence); err != nil {
		t.Fatalf("read outbox sequence: %v", err)
	}
	store := NewLiveOutboxEventStore(pool)
	records, err := store.Read(ctx, sequence-1, 1)
	if err != nil || len(records) != 1 || records[0].Envelope.ID != eventID {
		t.Fatalf("live read = %+v, %v", records, err)
	}
	if _, err := store.CurrentVersion(ctx, records[0].Stream); err != nil {
		t.Fatalf("live current version: %v", err)
	}
	if _, err := store.ReadStream(ctx, records[0].Stream, 0, 10); err == nil {
		t.Fatal("live ReadStream must be unsupported")
	}
	if _, err := store.Append(ctx, nil, "stream", 0, nil); !errors.Is(err, ErrOutboxReadOnly) {
		t.Fatalf("live append err = %v", err)
	}
	if _, err := store.Read(ctx, -1, 10); err == nil {
		t.Fatal("negative live cursor must fail")
	}
	if _, err := store.Read(ctx, 0, 0); err == nil {
		t.Fatal("zero live limit must fail")
	}
	if _, err := store.CurrentVersion(ctx, "invalid-stream"); err == nil {
		t.Fatal("invalid live stream must fail")
	}
	if _, err := (&LiveOutboxEventStore{}).Read(ctx, 0, 10); err == nil {
		t.Fatal("live store without pool must fail")
	}
	if _, err := (&LiveOutboxEventStore{}).CurrentVersion(ctx, "root:user:x"); err == nil {
		t.Fatal("live store without pool current version must fail")
	}
	if aggregateType, aggregateID, ok := splitStream("root:user:" + aggregateID); !ok || aggregateType != "user" || aggregateID == "" {
		t.Fatalf("splitStream = %q %q %v", aggregateType, aggregateID, ok)
	}
	for _, stream := range []string{"", "root", "root:user", "other:user:id", "root::id", "root:user:"} {
		if _, _, ok := splitStream(stream); ok {
			t.Fatalf("splitStream(%q) must fail", stream)
		}
	}

	storeWithDB := NewOutboxEventStore(pool)
	if events, err := NewOutboxEventStoreFromEvents(nil); err != nil {
		t.Fatalf("empty outbox snapshot: %v", err)
	} else if records, err := events.Read(ctx, 0, 10); err != nil || len(records) != 0 {
		t.Fatalf("empty outbox read = %+v, %v", records, err)
	}
	if err := storeWithDB.LoadSnapshot(ctx); err != nil {
		t.Fatalf("LoadSnapshot: %v", err)
	}
}
