// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Persistent shadow history projection with checkpoint
// +----------------------------------------------------------------------
package projection

import (
	"context"
	"time"

	"github.com/darkerjoe/liongo/core"
	"github.com/darkerjoe/liongo/ddd/domain/event"
	"github.com/darkerjoe/liongo/ddd/infrastructure/eventstore"
	liongoprojection "github.com/darkerjoe/liongo/ddd/infrastructure/projection"
	"github.com/darkerjoe/lioniam/application/domain"
)

// ShadowHistoryProjectionName is the checkpoint/read-model name used by the
// persistent shadow history path.
const ShadowHistoryProjectionName = "lioniam.application-history-shadow"

// PersistentShadowHistoryProjection writes history records through a
// HistoryRecorder, allowing the shadow read model to accumulate across runs.
type PersistentShadowHistoryProjection struct {
	History HistoryRecorder
}

var _ liongoprojection.Projection = (*PersistentShadowHistoryProjection)(nil)

func NewPersistentShadowHistoryProjection(history HistoryRecorder) *PersistentShadowHistoryProjection {
	return &PersistentShadowHistoryProjection{History: history}
}

func (p *PersistentShadowHistoryProjection) Name() string {
	return ShadowHistoryProjectionName
}

func (p *PersistentShadowHistoryProjection) Apply(ctx context.Context, _ core.Db, record event.Record) error {
	if !isHistoryEventType(record.Type) {
		return nil
	}
	if p == nil || p.History == nil {
		return nil
	}
	return p.History.Record(ctx, domain.EventHistoryRecord{
		EventID: record.ID, AggregateType: record.RootType, AggregateID: record.RootID,
		EventType: record.Type, Payload: append([]byte(nil), record.Payload...),
		OccurredAt: record.OccurredAt, ProjectedAt: time.Now().UTC(),
	})
}

// RunPersistentShadowHistory advances the persistent shadow read model using a
// durable checkpoint. The outbox snapshot must expose stable sequence positions.
func RunPersistentShadowHistory(ctx context.Context, store eventstore.Store, history HistoryRecorder, checkpoints liongoprojection.CheckpointStore, batchSize int) error {
	projector, err := liongoprojection.NewProjector(liongoprojection.Options{
		Store: store, Projection: NewPersistentShadowHistoryProjection(history),
		Checkpoints: checkpoints, BatchSize: batchSize, PollInterval: time.Millisecond,
		LeaseTTL: 30 * time.Second,
	})
	if err != nil {
		return err
	}
	for {
		processed, err := projector.RunOnce(ctx)
		if err != nil {
			return err
		}
		if processed == 0 {
			return nil
		}
	}
}
