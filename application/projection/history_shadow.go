// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Shadow history projection over the read-only outbox stream
// +----------------------------------------------------------------------
package projection

import (
	"context"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/darkerjoe/liongo/core"
	"github.com/darkerjoe/liongo/ddd/domain/event"
	"github.com/darkerjoe/liongo/ddd/infrastructure/eventstore"
	liongoprojection "github.com/darkerjoe/liongo/ddd/infrastructure/projection"
	"github.com/darkerjoe/lioniam/application/domain"
)

// ShadowHistoryProjection applies the same domain-event filter as the current
// worker, but writes only to memory so it can be compared with the production
// history read model.
type ShadowHistoryProjection struct {
	mu      sync.RWMutex
	records map[string]domain.EventHistoryRecord
}

var _ liongoprojection.Projection = (*ShadowHistoryProjection)(nil)

func NewShadowHistoryProjection() *ShadowHistoryProjection {
	return &ShadowHistoryProjection{records: make(map[string]domain.EventHistoryRecord)}
}

func (p *ShadowHistoryProjection) Name() string { return "lioniam.application-history-shadow" }

func (p *ShadowHistoryProjection) Apply(_ context.Context, _ core.Db, record event.Record) error {
	if !isHistoryEventType(record.Type) {
		return nil
	}
	projectedAt := time.Now().UTC()
	p.mu.Lock()
	p.records[record.ID] = domain.EventHistoryRecord{
		EventID: record.ID, AggregateType: record.RootType, AggregateID: record.RootID,
		EventType: record.Type, Payload: append([]byte(nil), record.Payload...),
		OccurredAt: record.OccurredAt, ProjectedAt: projectedAt,
	}
	p.mu.Unlock()
	return nil
}

func (p *ShadowHistoryProjection) Records() []domain.EventHistoryRecord {
	p.mu.RLock()
	records := make([]domain.EventHistoryRecord, 0, len(p.records))
	for _, record := range p.records {
		records = append(records, record)
	}
	p.mu.RUnlock()
	sort.Slice(records, func(i, j int) bool {
		if records[i].OccurredAt.Equal(records[j].OccurredAt) {
			return records[i].EventID < records[j].EventID
		}
		return records[i].OccurredAt.Before(records[j].OccurredAt)
	})
	return records
}

// RunShadowHistory reads an event store snapshot and applies it with Liongo's
// Projector using an in-memory checkpoint. The store must already be loaded
// (for an outbox snapshot, call OutboxEventStore.LoadSnapshot first).
func RunShadowHistory(ctx context.Context, store eventstore.Store, batchSize int) ([]domain.EventHistoryRecord, error) {
	shadow := NewShadowHistoryProjection()
	projector, err := liongoprojection.NewProjector(liongoprojection.Options{
		Store: store, Projection: shadow, Checkpoints: liongoprojection.NewMemoryCheckpoints(),
		BatchSize: batchSize, PollInterval: time.Millisecond,
	})
	if err != nil {
		return nil, err
	}
	for {
		processed, err := projector.RunOnce(ctx)
		if err != nil {
			return nil, err
		}
		if processed == 0 {
			break
		}
	}
	return shadow.Records(), nil
}

func isHistoryEventType(eventType string) bool {
	return strings.HasPrefix(eventType, "application.") ||
		strings.HasPrefix(eventType, "application_request.") ||
		strings.HasPrefix(eventType, "user.") ||
		strings.HasPrefix(eventType, "tenant.")
}
