// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Persistent shadow projection checkpoint tests
// +----------------------------------------------------------------------
package projection_test

import (
	"context"
	"testing"
	"time"

	liongoprojection "github.com/darkerjoe/liongo/ddd/infrastructure/projection"
	"github.com/darkerjoe/lioniam/application/projection"
	auditdomain "github.com/darkerjoe/lioniam/audit/domain"
	auditinfra "github.com/darkerjoe/lioniam/audit/infra"
)

func TestPersistentShadowHistoryCheckpointSkipsAppliedEvents(t *testing.T) {
	now := time.Date(2026, 12, 27, 9, 0, 0, 0, time.UTC)
	store, err := auditinfra.NewOutboxEventStoreFromEvents([]auditdomain.OutboxEvent{
		{ID: "event-1", Sequence: 10, EventType: "application.created", AggregateType: "application", AggregateID: "app-1", Payload: []byte(`{}`), AvailableAt: now, CreatedAt: now},
	})
	if err != nil {
		t.Fatal(err)
	}
	history := &recordingHistory{}
	checkpoints := liongoprojection.NewMemoryCheckpoints()
	if err := projection.RunPersistentShadowHistory(context.Background(), store, history, checkpoints, 10); err != nil {
		t.Fatal(err)
	}
	if len(history.records) != 1 || history.records[0].EventID != "event-1" {
		t.Fatalf("records=%+v", history.records)
	}
	history.records = nil
	if err := projection.RunPersistentShadowHistory(context.Background(), store, history, checkpoints, 10); err != nil {
		t.Fatal(err)
	}
	if len(history.records) != 0 {
		t.Fatalf("checkpoint did not skip applied events: %+v", history.records)
	}
}
