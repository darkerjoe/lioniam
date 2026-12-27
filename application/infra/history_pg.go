// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Event history read model with switchable physical table
// +----------------------------------------------------------------------
package infra

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/darkerjoe/lioniam/application/domain"
	"github.com/darkerjoe/lioniam/platform/database"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	LegacyHistoryTable = "domain_event_history"
	ShadowHistoryTable = "domain_event_history_shadow"
)

// EventHistoryStore is the PostgreSQL history read model. table selects the
// active read model during the staged legacy -> Liongo switch.
type EventHistoryStore struct {
	pool  *pgxpool.Pool
	table string
}

func NewEventHistoryStore(pool *pgxpool.Pool) *EventHistoryStore {
	return NewEventHistoryStoreForTable(pool, LegacyHistoryTable)
}

func NewEventHistoryStoreForTable(pool *pgxpool.Pool, table string) *EventHistoryStore {
	if table != ShadowHistoryTable {
		table = LegacyHistoryTable
	}
	return &EventHistoryStore{pool: pool, table: table}
}

func (s *EventHistoryStore) Record(ctx context.Context, record domain.EventHistoryRecord) error {
	if record.OccurredAt.IsZero() {
		record.OccurredAt = time.Now().UTC()
	}
	if len(record.Payload) == 0 {
		record.Payload = json.RawMessage(`{}`)
	}
	_, err := database.Conn(ctx, s.pool).Exec(ctx, `INSERT INTO `+s.table+`
		(event_id, aggregate_type, aggregate_id, event_type, payload, occurred_at)
		VALUES ($1::uuid, $2, $3::uuid, $4, $5::jsonb, $6)
		ON CONFLICT (event_id) DO NOTHING`,
		record.EventID, record.AggregateType, record.AggregateID, record.EventType, string(record.Payload), record.OccurredAt)
	if err != nil {
		return fmt.Errorf("domain event history: record: %w", err)
	}
	return nil
}

func (s *EventHistoryStore) FindByID(ctx context.Context, eventID string) (domain.EventHistoryRecord, error) {
	var record domain.EventHistoryRecord
	var payload []byte
	err := database.Conn(ctx, s.pool).QueryRow(ctx, `SELECT event_id::text, aggregate_type, aggregate_id::text, event_type,
		payload, occurred_at, projected_at FROM `+s.table+` WHERE event_id = $1::uuid`, eventID).Scan(
		&record.EventID, &record.AggregateType, &record.AggregateID, &record.EventType, &payload,
		&record.OccurredAt, &record.ProjectedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.EventHistoryRecord{}, domain.ErrNotFound
		}
		return domain.EventHistoryRecord{}, fmt.Errorf("domain event history: find: %w", err)
	}
	record.Payload = json.RawMessage(payload)
	return record, nil
}

func (s *EventHistoryStore) ListAll(ctx context.Context, limit, offset int) ([]domain.EventHistoryRecord, int64, error) {
	if limit <= 0 {
		limit = 500
	}
	if limit > 5000 {
		limit = 5000
	}
	if offset < 0 {
		offset = 0
	}
	var total int64
	if err := database.Conn(ctx, s.pool).QueryRow(ctx, `SELECT COUNT(*) FROM `+s.table).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("domain event history: count all: %w", err)
	}
	rows, err := database.Conn(ctx, s.pool).Query(ctx, `SELECT event_id::text, aggregate_type, aggregate_id::text,
		event_type, payload, occurred_at, projected_at FROM `+s.table+`
		ORDER BY occurred_at, event_id LIMIT $1 OFFSET $2`, limit, offset)
	if err != nil {
		return nil, 0, fmt.Errorf("domain event history: list all: %w", err)
	}
	defer rows.Close()
	records := make([]domain.EventHistoryRecord, 0, limit)
	for rows.Next() {
		var record domain.EventHistoryRecord
		var payload []byte
		if err := rows.Scan(&record.EventID, &record.AggregateType, &record.AggregateID, &record.EventType,
			&payload, &record.OccurredAt, &record.ProjectedAt); err != nil {
			return nil, 0, fmt.Errorf("domain event history: scan all: %w", err)
		}
		record.Payload = json.RawMessage(payload)
		records = append(records, record)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("domain event history: rows all: %w", err)
	}
	return records, total, nil
}

func (s *EventHistoryStore) List(ctx context.Context, aggregateType, aggregateID, eventType string, limit, offset int) ([]domain.EventHistoryRecord, int64, error) {
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}
	var total int64
	if err := database.Conn(ctx, s.pool).QueryRow(ctx, `SELECT COUNT(*) FROM `+s.table+`
		WHERE aggregate_type = $1 AND aggregate_id = $2::uuid AND ($3 = '' OR event_type = $3)`,
		aggregateType, aggregateID, eventType).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("domain event history: count: %w", err)
	}
	rows, err := database.Conn(ctx, s.pool).Query(ctx, `SELECT event_id::text, aggregate_type, aggregate_id::text, event_type, payload, occurred_at, projected_at
		FROM `+s.table+`
		WHERE aggregate_type = $1 AND aggregate_id = $2::uuid AND ($3 = '' OR event_type = $3)
		ORDER BY occurred_at DESC, event_id DESC LIMIT $4 OFFSET $5`, aggregateType, aggregateID, eventType, limit, offset)
	if err != nil {
		return nil, 0, fmt.Errorf("domain event history: list: %w", err)
	}
	defer rows.Close()
	var result []domain.EventHistoryRecord
	for rows.Next() {
		var record domain.EventHistoryRecord
		var payload []byte
		if err := rows.Scan(&record.EventID, &record.AggregateType, &record.AggregateID, &record.EventType, &payload, &record.OccurredAt, &record.ProjectedAt); err != nil {
			return nil, 0, fmt.Errorf("domain event history: scan: %w", err)
		}
		record.Payload = json.RawMessage(payload)
		result = append(result, record)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("domain event history: rows: %w", err)
	}
	return result, total, nil
}

func (s *EventHistoryStore) Cleanup(ctx context.Context, before time.Time) (int64, error) {
	if s == nil || s.pool == nil {
		return 0, nil
	}
	tag, err := s.pool.Exec(ctx, `DELETE FROM `+s.table+` WHERE occurred_at < $1`, before)
	if err != nil {
		return 0, fmt.Errorf("domain event history: cleanup: %w", err)
	}
	return tag.RowsAffected(), nil
}
