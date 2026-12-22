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
