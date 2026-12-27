// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Shadow history validation over outbox snapshot
// +----------------------------------------------------------------------
package projection_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/darkerjoe/liongo/ddd/domain/event"
	applicationdomain "github.com/darkerjoe/lioniam/application/domain"
	"github.com/darkerjoe/lioniam/application/projection"
	auditdomain "github.com/darkerjoe/lioniam/audit/domain"
	auditinfra "github.com/darkerjoe/lioniam/audit/infra"
)

type recordingHistory struct {
	records []applicationdomain.EventHistoryRecord
}

func (r *recordingHistory) Record(_ context.Context, record applicationdomain.EventHistoryRecord) error {
	r.records = append(r.records, record)
	return nil
}

func TestOutboxEventStoreSnapshotSemantics(t *testing.T) {
	t1 := time.Date(2026, 12, 27, 8, 0, 0, 0, time.UTC)
	events := []auditdomain.OutboxEvent{
		{ID: "event-1", EventType: "application.created", AggregateType: "application", AggregateID: "app-1", Payload: []byte(`{"name":"demo"}`), AvailableAt: t1, CreatedAt: t1},
		{ID: "event-2", EventType: "email.send", AggregateType: "identity", AggregateID: "user-1", Payload: []byte(`{"to":["a@example.com"]}`), AvailableAt: t1.Add(time.Second), CreatedAt: t1.Add(time.Second)},
	}
	store, err := auditinfra.NewOutboxEventStoreFromEvents(events)
	if err != nil {
		t.Fatal(err)
	}
	records, err := store.Read(context.Background(), 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 2 || records[0].Position != 1 || records[1].Position != 2 || records[0].Stream != "root:application:app-1" {
		t.Fatalf("records=%+v", records)
	}
	if _, err := store.Append(context.Background(), nil, "root:application:app-1", 0, []event.Envelope{{}}); !errors.Is(err, auditinfra.ErrOutboxReadOnly) {
		t.Fatalf("append err=%v", err)
	}
}

func TestShadowHistoryMatchesCurrentHistoryProjector(t *testing.T) {
	now := time.Date(2026, 12, 27, 8, 0, 0, 0, time.UTC)
	events := []auditdomain.OutboxEvent{
		{ID: "event-1", EventType: "application.created", AggregateType: "application", AggregateID: "app-1", Payload: []byte(`{"name":"demo"}`), AvailableAt: now, CreatedAt: now},
		{ID: "event-2", EventType: "email.send", AggregateType: "identity", AggregateID: "user-1", Payload: []byte(`{"to":["a@example.com"]}`), AvailableAt: now.Add(time.Second), CreatedAt: now.Add(time.Second)},
		{ID: "event-3", EventType: "user.created", AggregateType: "user", AggregateID: "user-1", Payload: []byte(`{"email":"a@example.com"}`), AvailableAt: now.Add(2 * time.Second), CreatedAt: now.Add(2 * time.Second)},
	}
	store, err := auditinfra.NewOutboxEventStoreFromEvents(events)
	if err != nil {
		t.Fatal(err)
	}
	shadow, err := projection.RunShadowHistory(context.Background(), store, 2)
	if err != nil {
		t.Fatal(err)
	}
	history := &recordingHistory{}
	current := &projection.HistoryProjector{History: history}
	for _, item := range events {
		if item.EventType == "email.send" {
			continue
		}
		if err := current.Handle(context.Background(), item); err != nil {
			t.Fatal(err)
		}
	}
	recorded := history.records
	if len(shadow) != 2 || len(recorded) != 2 {
		t.Fatalf("shadow=%+v current=%+v", shadow, recorded)
	}
	shadowIDs := map[string]bool{}
	for _, item := range shadow {
		shadowIDs[item.EventID] = true
	}
	for _, item := range recorded {
		if !shadowIDs[item.EventID] {
			t.Fatalf("shadow missing event %s", item.EventID)
		}
	}
}
