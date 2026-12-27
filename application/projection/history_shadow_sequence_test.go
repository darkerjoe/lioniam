// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Outbox sequence position tests
// +----------------------------------------------------------------------
package projection_test

import (
	"context"
	"testing"
	"time"

	auditdomain "github.com/darkerjoe/lioniam/audit/domain"
	auditinfra "github.com/darkerjoe/lioniam/audit/infra"
)

func TestOutboxEventStoreUsesStableSequencePositions(t *testing.T) {
	now := time.Date(2026, 12, 27, 9, 0, 0, 0, time.UTC)
	events := []auditdomain.OutboxEvent{
		{ID: "event-b", Sequence: 20, EventType: "application.created", AggregateType: "application", AggregateID: "app-2", Payload: []byte(`{}`), AvailableAt: now, CreatedAt: now},
		{ID: "event-a", Sequence: 10, EventType: "application.created", AggregateType: "application", AggregateID: "app-1", Payload: []byte(`{}`), AvailableAt: now, CreatedAt: now},
	}
	store, err := auditinfra.NewOutboxEventStoreFromEvents(events)
	if err != nil {
		t.Fatal(err)
	}
	records, err := store.Read(context.Background(), 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 2 || records[0].Position != 10 || records[1].Position != 20 {
		t.Fatalf("records=%+v", records)
	}
}
