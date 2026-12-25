// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Outbox 事件 PostgreSQL 仓储（M1 骨架）
// +----------------------------------------------------------------------
package infra

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/darkerjoe/lioniam/audit/domain"
	"github.com/darkerjoe/lioniam/platform/database"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// OutboxStore 基于 pgxpool 的 Outbox 仓储。
type OutboxStore struct {
	pool *pgxpool.Pool
}

// NewOutboxStore 创建 Outbox 仓储。
func NewOutboxStore(pool *pgxpool.Pool) *OutboxStore {
	return &OutboxStore{pool: pool}
}

// FetchPending 读取当前到期且未发布的事件；不修改领取状态，供测试/巡检使用。
func (s *OutboxStore) FetchPending(ctx context.Context, limit int) ([]domain.OutboxEvent, error) {
	if s == nil || s.pool == nil {
		return nil, nil
	}
	if limit <= 0 {
		limit = 20
	}
	rows, err := s.pool.Query(ctx, `SELECT id::text, event_type, aggregate_type, aggregate_id, payload, created_at, available_at, attempts
		FROM outbox_events
		WHERE published_at IS NULL AND available_at <= now()
		ORDER BY available_at
		LIMIT $1`, limit)
	if err != nil {
		return nil, fmt.Errorf("audit outbox: fetch pending: %w", err)
	}
	defer rows.Close()
	return scanOutboxRows(rows)
}

// ClaimPending 使用 FOR UPDATE SKIP LOCKED 抢占到期事件并设置租约。
// 单条 UPDATE 提交抢占结果，多个 Worker 可以安全并发运行；租约过期后未完成事件可被重新领取。
func (s *OutboxStore) ClaimPending(ctx context.Context, workerID string, limit int, lease time.Duration) ([]domain.OutboxEvent, error) {
	if s == nil || s.pool == nil {
		return nil, nil
	}
	if workerID == "" {
		return nil, fmt.Errorf("audit outbox: worker id is required")
	}
	if limit <= 0 {
		limit = 20
	}
	if lease <= 0 {
		lease = 2 * time.Minute
	}
	rows, err := s.pool.Query(ctx, `WITH candidates AS (
			SELECT id FROM outbox_events
			WHERE published_at IS NULL
			  AND available_at <= now()
			  AND (claimed_until IS NULL OR claimed_until <= now())
			ORDER BY available_at
			LIMIT $2
			FOR UPDATE SKIP LOCKED
		)
		UPDATE outbox_events e
		SET claimed_by = $1, claimed_until = now() + make_interval(secs => $3)
		FROM candidates c
		WHERE e.id = c.id
		RETURNING e.id::text, e.event_type, e.aggregate_type, e.aggregate_id, e.payload, e.created_at, e.available_at, e.attempts`,
		workerID, limit, lease.Seconds())
	if err != nil {
		return nil, fmt.Errorf("audit outbox: claim pending: %w", err)
	}
	defer rows.Close()
	return scanOutboxRows(rows)
}

func scanOutboxRows(rows pgx.Rows) ([]domain.OutboxEvent, error) {
	var events []domain.OutboxEvent
	for rows.Next() {
		var event domain.OutboxEvent
		var payload []byte
		if err := rows.Scan(&event.ID, &event.EventType, &event.AggregateType, &event.AggregateID, &payload, &event.CreatedAt, &event.AvailableAt, &event.Attempts); err != nil {
			return nil, fmt.Errorf("audit outbox: scan event: %w", err)
		}
		event.Payload = json.RawMessage(payload)
		events = append(events, event)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("audit outbox: iterate events: %w", err)
	}
	return events, nil
}

// MarkPublished 标记当前 Worker 领取的事件已发布。
func (s *OutboxStore) MarkPublished(ctx context.Context, id, workerID string) error {
	if s == nil || s.pool == nil {
		return nil
	}
	_, err := s.pool.Exec(ctx, `UPDATE outbox_events
		SET published_at = now(), claimed_by = NULL, claimed_until = NULL
		WHERE id = $1::uuid AND published_at IS NULL AND claimed_by = $2`, id, workerID)
	if err != nil {
		return fmt.Errorf("audit outbox: mark published: %w", err)
	}
	return nil
}

// MarkFailed 记录失败并设置下一次尝试时间（指数退避，上限 5 分钟）。
func (s *OutboxStore) MarkFailed(ctx context.Context, id, workerID string, cause error) error {
	if s == nil || s.pool == nil {
		return nil
	}
	message := ""
	if cause != nil {
		message = cause.Error()
	}
	_, err := s.pool.Exec(ctx, `UPDATE outbox_events
		SET attempts = attempts + 1,
		    last_error = $3,
		    available_at = now() + make_interval(secs => LEAST(300, 5 * power(2, LEAST(attempts, 6)))),
		    claimed_by = NULL,
		    claimed_until = NULL
		WHERE id = $1::uuid AND claimed_by = $2`, id, workerID, message)
	if err != nil {
		return fmt.Errorf("audit outbox: mark failed: %w", err)
	}
	return nil
}

// CleanupPublished 删除 before 之前已发布的历史事件。
func (s *OutboxStore) CleanupPublished(ctx context.Context, before time.Time) (int64, error) {
	if s == nil || s.pool == nil {
		return 0, nil
	}
	tag, err := s.pool.Exec(ctx, `DELETE FROM outbox_events WHERE published_at IS NOT NULL AND published_at < $1`, before)
	if err != nil {
		return 0, fmt.Errorf("audit outbox: cleanup published: %w", err)
	}
	return tag.RowsAffected(), nil
}

// Stats 返回 Outbox 队列的当前积压、领取和租约过期情况。
func (s *OutboxStore) Stats(ctx context.Context) (domain.OutboxStats, error) {
	if s == nil || s.pool == nil {
		return domain.OutboxStats{}, nil
	}
	var stats domain.OutboxStats
	err := s.pool.QueryRow(ctx, `SELECT
		COUNT(*) FILTER (WHERE published_at IS NULL),
		COUNT(*) FILTER (WHERE published_at IS NULL AND claimed_until > now()),
		COUNT(*) FILTER (WHERE published_at IS NULL AND claimed_until IS NOT NULL AND claimed_until <= now()),
		COUNT(*) FILTER (WHERE published_at IS NULL AND available_at <= now() AND (claimed_until IS NULL OR claimed_until <= now())),
		COALESCE(EXTRACT(EPOCH FROM (now() - MIN(available_at) FILTER (
			WHERE published_at IS NULL AND available_at <= now() AND (claimed_until IS NULL OR claimed_until <= now())
		))), 0)
		FROM outbox_events`).Scan(
		&stats.Pending, &stats.Claimed, &stats.ExpiredClaims, &stats.Due, &stats.OldestDueAgeSeconds,
	)
	if err != nil {
		return domain.OutboxStats{}, fmt.Errorf("audit outbox: stats: %w", err)
	}
	return stats, nil
}

// Enqueue 写入一条 Outbox 事件；业务事务可用此实现，M1 先保留最小接口。
func (s *OutboxStore) Enqueue(ctx context.Context, event domain.OutboxEvent) error {
	if s == nil || s.pool == nil {
		return fmt.Errorf("audit outbox: store is not configured")
	}
	if event.ID == "" {
		return fmt.Errorf("audit outbox: event id is required")
	}
	if event.AvailableAt.IsZero() {
		event.AvailableAt = time.Now().UTC()
	}
	if len(event.Payload) == 0 {
		event.Payload = json.RawMessage(`{}`)
	}
	_, err := database.Conn(ctx, s.pool).Exec(ctx, `INSERT INTO outbox_events (id, event_type, aggregate_type, aggregate_id, payload, available_at)
		VALUES ($1::uuid, $2, $3, $4, $5::jsonb, $6)`,
		event.ID, event.EventType, event.AggregateType, event.AggregateID, string(event.Payload), event.AvailableAt)
	if err != nil {
		return fmt.Errorf("audit outbox: enqueue: %w", err)
	}
	return nil
}
