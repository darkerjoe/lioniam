// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Persistent shadow history read model for Liongo Projection
// +----------------------------------------------------------------------
package infra

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/darkerjoe/lioniam/application/domain"
	"github.com/darkerjoe/lioniam/platform/database"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ShadowHistoryStore stores the shadow projection in its own table.
type ShadowHistoryStore struct {
	pool *pgxpool.Pool
}

func NewShadowHistoryStore(pool *pgxpool.Pool) *ShadowHistoryStore {
	return &ShadowHistoryStore{pool: pool}
}

var _ interface {
	Record(ctx context.Context, record domain.EventHistoryRecord) error
} = (*ShadowHistoryStore)(nil)

func (s *ShadowHistoryStore) Record(ctx context.Context, record domain.EventHistoryRecord) error {
	if record.OccurredAt.IsZero() {
		record.OccurredAt = time.Now().UTC()
	}
	if len(record.Payload) == 0 {
		record.Payload = json.RawMessage(`{}`)
	}
	_, err := database.Conn(ctx, s.pool).Exec(ctx, `INSERT INTO domain_event_history_shadow
		(event_id, aggregate_type, aggregate_id, event_type, payload, occurred_at)
		VALUES ($1::uuid, $2, $3::uuid, $4, $5::jsonb, $6)
		ON CONFLICT (event_id) DO NOTHING`,
		record.EventID, record.AggregateType, record.AggregateID, record.EventType, string(record.Payload), record.OccurredAt)
	if err != nil {
		return fmt.Errorf("shadow event history: record: %w", err)
	}
	return nil
}

func (s *ShadowHistoryStore) ListAll(ctx context.Context, limit, offset int) ([]domain.EventHistoryRecord, int64, error) {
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
	if err := database.Conn(ctx, s.pool).QueryRow(ctx, `SELECT COUNT(*) FROM domain_event_history_shadow`).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("shadow event history: count all: %w", err)
	}
	rows, err := database.Conn(ctx, s.pool).Query(ctx, `SELECT event_id::text, aggregate_type, aggregate_id::text,
		event_type, payload, occurred_at, projected_at FROM domain_event_history_shadow
		ORDER BY occurred_at, event_id LIMIT $1 OFFSET $2`, limit, offset)
	if err != nil {
		return nil, 0, fmt.Errorf("shadow event history: list all: %w", err)
	}
	defer rows.Close()
	records := make([]domain.EventHistoryRecord, 0, limit)
	for rows.Next() {
		var record domain.EventHistoryRecord
		var payload []byte
		if err := rows.Scan(&record.EventID, &record.AggregateType, &record.AggregateID, &record.EventType,
			&payload, &record.OccurredAt, &record.ProjectedAt); err != nil {
			return nil, 0, fmt.Errorf("shadow event history: scan all: %w", err)
		}
		record.Payload = json.RawMessage(payload)
		records = append(records, record)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("shadow event history: rows all: %w", err)
	}
	return records, total, nil
}

// Clear removes only the shadow read model.
func (s *ShadowHistoryStore) Clear(ctx context.Context) error {
	_, err := database.Conn(ctx, s.pool).Exec(ctx, `DELETE FROM domain_event_history_shadow`)
	if err != nil {
		return fmt.Errorf("shadow event history: clear: %w", err)
	}
	return nil
}

// Cleanup removes shadow rows older than before.
func (s *ShadowHistoryStore) Cleanup(ctx context.Context, before time.Time) (int64, error) {
	if s == nil || s.pool == nil {
		return 0, nil
	}
	tag, err := s.pool.Exec(ctx, `DELETE FROM domain_event_history_shadow WHERE occurred_at < $1`, before)
	if err != nil {
		return 0, fmt.Errorf("shadow event history: cleanup: %w", err)
	}
	return tag.RowsAffected(), nil
}
