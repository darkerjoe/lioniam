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

// EventHistoryStore 是 domain_event_history 读模型的 PostgreSQL 实现。
type EventHistoryStore struct {
	pool *pgxpool.Pool
}

func NewEventHistoryStore(pool *pgxpool.Pool) *EventHistoryStore {
	return &EventHistoryStore{pool: pool}
}

// Record 幂等写入事件投影；重复投递同一 event_id 不产生新行。
func (s *EventHistoryStore) Record(ctx context.Context, record domain.EventHistoryRecord) error {
	if record.OccurredAt.IsZero() {
		record.OccurredAt = time.Now().UTC()
	}
	if len(record.Payload) == 0 {
		record.Payload = json.RawMessage(`{}`)
	}
	_, err := database.Conn(ctx, s.pool).Exec(ctx, `INSERT INTO domain_event_history
		(event_id, aggregate_type, aggregate_id, event_type, payload, occurred_at)
		VALUES ($1::uuid, $2, $3::uuid, $4, $5::jsonb, $6)
		ON CONFLICT (event_id) DO NOTHING`,
		record.EventID, record.AggregateType, record.AggregateID, record.EventType, string(record.Payload), record.OccurredAt)
	if err != nil {
		return fmt.Errorf("domain event history: record: %w", err)
	}
	return nil
}

// FindByID reads one event history record for the ReadDAO Find contract.
func (s *EventHistoryStore) FindByID(ctx context.Context, eventID string) (domain.EventHistoryRecord, error) {
	var record domain.EventHistoryRecord
	var payload []byte
	err := database.Conn(ctx, s.pool).QueryRow(ctx, `SELECT event_id::text, aggregate_type, aggregate_id::text, event_type,
		payload, occurred_at, projected_at FROM domain_event_history WHERE event_id = $1::uuid`, eventID).Scan(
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

// ListAll reads all projected history in pages for shadow comparison.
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
	if err := database.Conn(ctx, s.pool).QueryRow(ctx, `SELECT COUNT(*) FROM domain_event_history`).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("domain event history: count all: %w", err)
	}
	rows, err := database.Conn(ctx, s.pool).Query(ctx, `SELECT event_id::text, aggregate_type, aggregate_id::text,
		event_type, payload, occurred_at, projected_at FROM domain_event_history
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

// List 按聚合分页读取事件历史，可按事件类型过滤，最新事件在前。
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
	if err := database.Conn(ctx, s.pool).QueryRow(ctx, `SELECT COUNT(*) FROM domain_event_history
		WHERE aggregate_type = $1 AND aggregate_id = $2::uuid AND ($3 = '' OR event_type = $3)`,
		aggregateType, aggregateID, eventType).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("domain event history: count: %w", err)
	}
	rows, err := database.Conn(ctx, s.pool).Query(ctx, `SELECT event_id::text, aggregate_type, aggregate_id::text, event_type, payload, occurred_at, projected_at
		FROM domain_event_history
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

// Cleanup 删除 occurred_at 早于 before 的历史事件。
func (s *EventHistoryStore) Cleanup(ctx context.Context, before time.Time) (int64, error) {
	if s == nil || s.pool == nil {
		return 0, nil
	}
	tag, err := s.pool.Exec(ctx, `DELETE FROM domain_event_history WHERE occurred_at < $1`, before)
	if err != nil {
		return 0, fmt.Errorf("domain event history: cleanup: %w", err)
	}
	return tag.RowsAffected(), nil
}
