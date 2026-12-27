// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Read-only outbox snapshot adapter for Liongo eventstore
// +----------------------------------------------------------------------
package infra

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/darkerjoe/liongo/core"
	"github.com/darkerjoe/liongo/ddd/domain/event"
	"github.com/darkerjoe/liongo/ddd/infrastructure/eventstore"
	auditdomain "github.com/darkerjoe/lioniam/audit/domain"
	"github.com/darkerjoe/lioniam/platform/database"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ErrOutboxReadOnly is returned when Append is attempted on the snapshot.
var ErrOutboxReadOnly = errors.New("audit outbox event store: read only")

// OutboxEventStore presents a deterministic outbox snapshot through Liongo's
// eventstore.Store contract. It is intended for shadow projection validation;
// it never writes to outbox_events.
type OutboxEventStore struct {
	pool *pgxpool.Pool

	mu      sync.RWMutex
	records []event.Record
	streams map[string][]event.Record
	loaded  bool
}

var _ eventstore.Store = (*OutboxEventStore)(nil)

func NewOutboxEventStore(pool *pgxpool.Pool) *OutboxEventStore {
	return &OutboxEventStore{pool: pool, streams: make(map[string][]event.Record)}
}

// NewOutboxEventStoreFromEvents builds an in-memory snapshot for tests and
// offline shadow runs.
func NewOutboxEventStoreFromEvents(events []auditdomain.OutboxEvent) (*OutboxEventStore, error) {
	store := &OutboxEventStore{streams: make(map[string][]event.Record)}
	if err := store.replace(events); err != nil {
		return nil, err
	}
	return store, nil
}

// LoadSnapshot refreshes the adapter from outbox_events. The ordering follows
// the worker claim order (available_at, id), not the insert order.
func (s *OutboxEventStore) LoadSnapshot(ctx context.Context) error {
	if s == nil {
		return errors.New("audit outbox event store: store is missing")
	}
	if s.pool == nil {
		s.mu.RLock()
		loaded := s.loaded
		s.mu.RUnlock()
		if loaded {
			return nil
		}
		return errors.New("audit outbox event store: pool is missing")
	}
	rows, err := database.Conn(ctx, s.pool).Query(ctx, `SELECT id::text, sequence, event_type, aggregate_type, aggregate_id,
		payload, created_at, available_at FROM outbox_events
		ORDER BY sequence, id`)
	if err != nil {
		return fmt.Errorf("audit outbox event store: load: %w", err)
	}
	defer rows.Close()
	events := make([]auditdomain.OutboxEvent, 0)
	for rows.Next() {
		var item auditdomain.OutboxEvent
		if err := rows.Scan(&item.ID, &item.Sequence, &item.EventType, &item.AggregateType, &item.AggregateID,
			&item.Payload, &item.CreatedAt, &item.AvailableAt); err != nil {
			return fmt.Errorf("audit outbox event store: scan: %w", err)
		}
		events = append(events, item)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("audit outbox event store: rows: %w", err)
	}
	return s.replace(events)
}

func (s *OutboxEventStore) replace(events []auditdomain.OutboxEvent) error {
	ordered := append([]auditdomain.OutboxEvent(nil), events...)
	stable := len(ordered) > 0
	for _, item := range ordered {
		if item.Sequence <= 0 {
			stable = false
			break
		}
	}
	if stable {
		sort.SliceStable(ordered, func(i, j int) bool { return ordered[i].Sequence < ordered[j].Sequence })
	} else {
		sort.SliceStable(ordered, func(i, j int) bool {
			left, right := ordered[i], ordered[j]
			leftTime := left.AvailableAt
			if leftTime.IsZero() {
				leftTime = left.CreatedAt
			}
			rightTime := right.AvailableAt
			if rightTime.IsZero() {
				rightTime = right.CreatedAt
			}
			if leftTime.Equal(rightTime) {
				return left.ID < right.ID
			}
			return leftTime.Before(rightTime)
		})
	}
	records := make([]event.Record, 0, len(ordered))
	streams := make(map[string][]event.Record)
	streamVersions := make(map[string]int64)
	for index, item := range ordered {
		stream := event.StreamName(item.AggregateType, item.AggregateID)
		streamVersions[stream]++
		occurredAt := item.AvailableAt
		if occurredAt.IsZero() {
			occurredAt = item.CreatedAt
		}
		if occurredAt.IsZero() {
			occurredAt = time.Now().UTC()
		}
		position := int64(index + 1)
		if stable {
			position = item.Sequence
		}
		record := event.Record{
			Position: position, Stream: stream, StreamVersion: streamVersions[stream],
			Envelope: event.Envelope{
				ID: item.ID, Type: item.EventType, SchemaVersion: 1,
				RootID: item.AggregateID, RootType: item.AggregateType, OccurredAt: occurredAt,
				Payload: append([]byte(nil), item.Payload...),
			},
		}
		if err := record.Envelope.Validate(); err != nil {
			return fmt.Errorf("audit outbox event store: event %s: %w", item.ID, err)
		}
		records = append(records, record)
		streams[stream] = append(streams[stream], record)
	}
	s.mu.Lock()
	s.records = records
	s.streams = streams
	s.loaded = true
	s.mu.Unlock()
	return nil
}

func (s *OutboxEventStore) CurrentVersion(ctx context.Context, stream string) (int64, error) {
	if s == nil {
		return 0, errors.New("audit outbox event store is nil")
	}
	if err := contextError(ctx); err != nil {
		return 0, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	records := s.streams[stream]
	if len(records) == 0 {
		return 0, nil
	}
	return records[len(records)-1].StreamVersion, nil
}

func (s *OutboxEventStore) Append(context.Context, core.Db, string, int64, []event.Envelope) ([]event.Record, error) {
	return nil, ErrOutboxReadOnly
}

func (s *OutboxEventStore) Read(ctx context.Context, fromPosition int64, limit int) ([]event.Record, error) {
	if s == nil {
		return nil, errors.New("audit outbox event store is nil")
	}
	if err := contextError(ctx); err != nil {
		return nil, err
	}
	if fromPosition < 0 {
		return nil, eventstore.ErrInvalidCursor
	}
	if limit <= 0 {
		return nil, eventstore.ErrInvalidLimit
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make([]event.Record, 0, limit)
	for _, record := range s.records {
		if record.Position <= fromPosition {
			continue
		}
		result = append(result, cloneRecord(record))
		if len(result) == limit {
			break
		}
	}
	return result, nil
}

func (s *OutboxEventStore) ReadStream(ctx context.Context, stream string, fromVersion int64, limit int) ([]event.Record, error) {
	if s == nil {
		return nil, errors.New("audit outbox event store is nil")
	}
	if err := contextError(ctx); err != nil {
		return nil, err
	}
	if fromVersion < 0 {
		return nil, eventstore.ErrInvalidCursor
	}
	if limit <= 0 {
		return nil, eventstore.ErrInvalidLimit
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make([]event.Record, 0, limit)
	for _, record := range s.streams[stream] {
		if record.StreamVersion <= fromVersion {
			continue
		}
		result = append(result, cloneRecord(record))
		if len(result) == limit {
			break
		}
	}
	return result, nil
}

func contextError(ctx context.Context) error {
	if ctx == nil {
		return nil
	}
	return ctx.Err()
}

func cloneRecord(record event.Record) event.Record {
	record.Payload = append([]byte(nil), record.Payload...)
	if record.Metadata != nil {
		metadata := make(map[string]string, len(record.Metadata))
		for key, value := range record.Metadata {
			metadata[key] = value
		}
		record.Metadata = metadata
	}
	return record
}
