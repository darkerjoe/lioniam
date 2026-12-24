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

// EventHistoryStore 是 application_event_history 读模型的 PostgreSQL 实现。
type EventHistoryStore struct {
	pool *pgxpool.Pool
}

func NewEventHistoryStore(pool *pgxpool.Pool) *EventHistoryStore {
	return &EventHistoryStore{pool: pool}
}

// Record 幂等写入事件投影；重复投递同一 event_id 不产生新行。
func (s *EventHistoryStore) Record(ctx context.Context, record domain.ApplicationEventRecord) error {
	if record.OccurredAt.IsZero() {
		record.OccurredAt = time.Now().UTC()
	}
	if len(record.Payload) == 0 {
		record.Payload = json.RawMessage(`{}`)
	}
	_, err := database.Conn(ctx, s.pool).Exec(ctx, `INSERT INTO application_event_history
		(event_id, app_id, event_type, payload, occurred_at)
		VALUES ($1::uuid, $2::uuid, $3, $4::jsonb, $5)
		ON CONFLICT (event_id) DO NOTHING`,
		record.EventID, record.AppID, record.EventType, string(record.Payload), record.OccurredAt)
	if err != nil {
		return fmt.Errorf("application event history: record: %w", err)
	}
	return nil
}

// List 按应用分页读取事件历史，最新事件在前。
func (s *EventHistoryStore) List(ctx context.Context, appID string, limit, offset int) ([]domain.ApplicationEventRecord, int64, error) {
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
	if err := database.Conn(ctx, s.pool).QueryRow(ctx, `SELECT COUNT(*) FROM application_event_history WHERE app_id = $1::uuid`, appID).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("application event history: count: %w", err)
	}
	rows, err := database.Conn(ctx, s.pool).Query(ctx, `SELECT event_id::text, app_id::text, event_type, payload, occurred_at, projected_at
		FROM application_event_history WHERE app_id = $1::uuid
		ORDER BY occurred_at DESC, event_id DESC LIMIT $2 OFFSET $3`, appID, limit, offset)
	if err != nil {
		return nil, 0, fmt.Errorf("application event history: list: %w", err)
	}
	defer rows.Close()
	var result []domain.ApplicationEventRecord
	for rows.Next() {
		var record domain.ApplicationEventRecord
		var payload []byte
		if err := rows.Scan(&record.EventID, &record.AppID, &record.EventType, &payload, &record.OccurredAt, &record.ProjectedAt); err != nil {
			return nil, 0, fmt.Errorf("application event history: scan: %w", err)
		}
		record.Payload = json.RawMessage(payload)
		result = append(result, record)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("application event history: rows: %w", err)
	}
	return result, total, nil
}
