// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Live read-only outbox event stream for production projection
// +----------------------------------------------------------------------
package infra

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/darkerjoe/liongo/core"
	"github.com/darkerjoe/liongo/ddd/domain/event"
	"github.com/darkerjoe/liongo/ddd/infrastructure/eventstore"
	"github.com/darkerjoe/lioniam/platform/database"
	"github.com/jackc/pgx/v5/pgxpool"
)

// LiveOutboxEventStore reads outbox_events by stable sequence for a continuous
// Liongo Projector. It never appends or mutates outbox rows.
type LiveOutboxEventStore struct {
	pool *pgxpool.Pool
}

var _ eventstore.Store = (*LiveOutboxEventStore)(nil)

func NewLiveOutboxEventStore(pool *pgxpool.Pool) *LiveOutboxEventStore {
	return &LiveOutboxEventStore{pool: pool}
}

func (s *LiveOutboxEventStore) Append(context.Context, core.Db, string, int64, []event.Envelope) ([]event.Record, error) {
	return nil, ErrOutboxReadOnly
}

func (s *LiveOutboxEventStore) Read(ctx context.Context, fromPosition int64, limit int) ([]event.Record, error) {
	if s == nil || s.pool == nil {
		return nil, errors.New("audit live outbox event store: pool is missing")
	}
	if fromPosition < 0 {
		return nil, eventstore.ErrInvalidCursor
	}
	if limit <= 0 {
		return nil, eventstore.ErrInvalidLimit
	}
	rows, err := database.Conn(ctx, s.pool).Query(ctx, `SELECT id::text, sequence, event_type, aggregate_type,
		aggregate_id, payload, created_at, available_at,
		ROW_NUMBER() OVER (PARTITION BY aggregate_type, aggregate_id ORDER BY sequence)::bigint
		FROM outbox_events WHERE sequence > $1 ORDER BY sequence LIMIT $2`, fromPosition, limit)
	if err != nil {
		return nil, fmt.Errorf("audit live outbox event store: read: %w", err)
	}
	defer rows.Close()
	records := make([]event.Record, 0, limit)
	for rows.Next() {
		var (
			id, eventType, aggregateType, aggregateID string
			sequence, streamVersion                   int64
			payload                                   []byte
			createdAt, availableAt                    time.Time
		)
		if err := rows.Scan(&id, &sequence, &eventType, &aggregateType, &aggregateID, &payload,
			&createdAt, &availableAt, &streamVersion); err != nil {
			return nil, fmt.Errorf("audit live outbox event store: scan: %w", err)
		}
		occurredAt := availableAt
		if occurredAt.IsZero() {
			occurredAt = createdAt
		}
		record := event.Record{
			Position: sequence, Stream: event.StreamName(aggregateType, aggregateID), StreamVersion: streamVersion,
			Envelope: event.Envelope{
				ID: id, Type: eventType, SchemaVersion: 1, RootID: aggregateID, RootType: aggregateType,
				OccurredAt: occurredAt, Payload: payload,
			},
		}
		if err := record.Envelope.Validate(); err != nil {
			return nil, fmt.Errorf("audit live outbox event store: event %s: %w", id, err)
		}
		records = append(records, record)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("audit live outbox event store: rows: %w", err)
	}
	return records, nil
}

func (s *LiveOutboxEventStore) CurrentVersion(ctx context.Context, stream string) (int64, error) {
	if s == nil || s.pool == nil {
		return 0, errors.New("audit live outbox event store: pool is missing")
	}
	aggregateType, aggregateID, ok := splitStream(stream)
	if !ok {
		return 0, eventstore.ErrInvalidStream
	}
	var version int64
	if err := database.Conn(ctx, s.pool).QueryRow(ctx, `SELECT COUNT(*)::bigint FROM outbox_events
		WHERE aggregate_type = $1 AND aggregate_id = $2`, aggregateType, aggregateID).Scan(&version); err != nil {
		return 0, fmt.Errorf("audit live outbox event store: current version: %w", err)
	}
	return version, nil
}

func (s *LiveOutboxEventStore) ReadStream(context.Context, string, int64, int) ([]event.Record, error) {
	// The live adapter uses a global sequence cursor; callers should use Read.
	return nil, eventstore.ErrUnsupportedStore
}

func splitStream(stream string) (string, string, bool) {
	parts := strings.SplitN(stream, ":", 3)
	if len(parts) != 3 || parts[0] != "root" || parts[1] == "" || parts[2] == "" {
		return "", "", false
	}
	return parts[1], parts[2], true
}
