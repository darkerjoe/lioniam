// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: 审计事件 PostgreSQL 仓储（M2）
// +----------------------------------------------------------------------
package infra

import (
	"context"
	"fmt"

	auditdomain "github.com/darkerjoe/lioniam/audit/domain"
	"github.com/darkerjoe/lioniam/platform/database"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// AuditStore 追加写 audit_events。
type AuditStore struct {
	pool *pgxpool.Pool
}

// NewAuditStore 创建审计仓储。
func NewAuditStore(pool *pgxpool.Pool) *AuditStore {
	return &AuditStore{pool: pool}
}

func (s *AuditStore) List(ctx context.Context, filter auditdomain.AuditFilter) ([]auditdomain.AuditEvent, int64, error) {
	where := "WHERE 1 = 1"
	args := make([]any, 0, 6)
	add := func(column, operator string, value any) {
		args = append(args, value)
		where += fmt.Sprintf(" AND %s %s $%d", column, operator, len(args))
	}
	if filter.TenantID != "" {
		args = append(args, filter.TenantID)
		where += fmt.Sprintf(" AND tenant_id = $%d::uuid", len(args))
	}
	if filter.ActorType != "" {
		add("actor_type", "=", filter.ActorType)
	}
	if filter.ActorID != "" {
		add("actor_id", "=", filter.ActorID)
	}
	if filter.Action != "" {
		add("action", "=", filter.Action)
	}
	if filter.From != nil {
		add("occurred_at", ">=", *filter.From)
	}
	if filter.To != nil {
		add("occurred_at", "<=", *filter.To)
	}
	var total int64
	if err := database.Conn(ctx, s.pool).QueryRow(ctx, `SELECT COUNT(*) FROM audit_events `+where, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("audit: count: %w", err)
	}
	limit := filter.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 100 {
		limit = 100
	}
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}
	args = append(args, limit, offset)
	query := `SELECT id::text, occurred_at, COALESCE(tenant_id::text, ''), COALESCE(app_id::text, ''),
		actor_type, COALESCE(actor_id, ''), COALESCE(actor_ip::text, ''), action,
		COALESCE(target_type, ''), COALESCE(target_id, ''), result, COALESCE(reason, ''),
		COALESCE(request_id, ''), COALESCE(metadata, '{}'::jsonb)
		FROM audit_events ` + where + fmt.Sprintf(` ORDER BY occurred_at DESC, id DESC LIMIT $%d OFFSET $%d`, len(args)-1, len(args))
	rows, err := database.Conn(ctx, s.pool).Query(ctx, query, args...)
	if err != nil {
		return nil, 0, fmt.Errorf("audit: list: %w", err)
	}
	defer rows.Close()
	var result []auditdomain.AuditEvent
	for rows.Next() {
		var event auditdomain.AuditEvent
		if err := rows.Scan(&event.ID, &event.OccurredAt, &event.TenantID, &event.AppID, &event.ActorType,
			&event.ActorID, &event.ActorIP, &event.Action, &event.TargetType, &event.TargetID,
			&event.Result, &event.Reason, &event.RequestID, &event.Metadata); err != nil {
			return nil, 0, fmt.Errorf("audit: scan: %w", err)
		}
		result = append(result, event)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("audit: rows: %w", err)
	}
	return result, total, nil
}

// Get reads one audit event by ID.
func (s *AuditStore) Get(ctx context.Context, id string) (auditdomain.AuditEvent, error) {
	var event auditdomain.AuditEvent
	err := database.Conn(ctx, s.pool).QueryRow(ctx, `SELECT id::text, occurred_at,
		COALESCE(tenant_id::text, ''), COALESCE(app_id::text, ''), actor_type,
		COALESCE(actor_id, ''), COALESCE(actor_ip::text, ''), action,
		COALESCE(target_type, ''), COALESCE(target_id, ''), result,
		COALESCE(reason, ''), COALESCE(request_id, ''), COALESCE(metadata, '{}'::jsonb)
		FROM audit_events WHERE id = $1::uuid`, id).Scan(
		&event.ID, &event.OccurredAt, &event.TenantID, &event.AppID, &event.ActorType,
		&event.ActorID, &event.ActorIP, &event.Action, &event.TargetType, &event.TargetID,
		&event.Result, &event.Reason, &event.RequestID, &event.Metadata,
	)
	if err != nil {
		if err == pgx.ErrNoRows {
			return auditdomain.AuditEvent{}, pgx.ErrNoRows
		}
		return auditdomain.AuditEvent{}, fmt.Errorf("audit: get: %w", err)
	}
	return event, nil
}

// Record 写入审计事件；事件 ID、时间等未填字段由调用方补齐。
func (s *AuditStore) Record(ctx context.Context, event auditdomain.AuditEvent) error {
	metadata := event.Metadata
	if len(metadata) == 0 {
		metadata = []byte(`{}`)
	}
	_, err := database.Conn(ctx, s.pool).Exec(ctx, `INSERT INTO audit_events (
		id, occurred_at, tenant_id, app_id, actor_type, actor_id, actor_ip,
		action, target_type, target_id, result, reason, request_id, metadata
	) VALUES (
		$1::uuid, $2, NULLIF($3, '')::uuid, NULLIF($4, '')::uuid, $5, NULLIF($6, ''),
		NULLIF($7, '')::inet, $8, NULLIF($9, ''), NULLIF($10, ''), $11, NULLIF($12, ''), NULLIF($13, ''), $14::jsonb
	)`,
		event.ID, event.OccurredAt, event.TenantID, event.AppID, event.ActorType, event.ActorID, event.ActorIP,
		event.Action, event.TargetType, event.TargetID, event.Result, event.Reason, event.RequestID, string(metadata))
	if err != nil {
		return fmt.Errorf("audit: record: %w", err)
	}
	return nil
}
