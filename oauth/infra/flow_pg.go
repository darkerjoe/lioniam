// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: 授权请求流程上下文 PostgreSQL 仓储（M2/M3 边界）
// +----------------------------------------------------------------------
package infra

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/darkerjoe/lioniam/oauth/service"
	"github.com/darkerjoe/lioniam/platform/database"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// FlowStore 实现 service.FlowStore。
type FlowStore struct {
	pool *pgxpool.Pool
}

// NewFlowStore 创建流程上下文仓储。
func NewFlowStore(pool *pgxpool.Pool) *FlowStore {
	return &FlowStore{pool: pool}
}

// FindFlow 读取未过期的授权请求与应用品牌字段。
func (s *FlowStore) FindFlow(ctx context.Context, requestID string, now time.Time) (service.FlowRecord, error) {
	var record service.FlowRecord
	var scope string
	err := database.Conn(ctx, s.pool).QueryRow(ctx, `SELECT r.id::text, a.app_id::text, a.slug, a.name, a.branding, r.scope, r.expires_at
		FROM oauth_authorize_requests r
		JOIN applications a ON a.app_id = r.app_id
		WHERE r.id = $1::uuid AND a.status = 'active'
		  AND r.status IN ('pending_login', 'pending_authorization') AND r.expires_at > $2`,
		requestID, now).Scan(&record.RequestID, &record.AppID, &record.AppSlug, &record.AppName,
		&record.BrandingRaw, &scope, &record.ExpiresAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return service.FlowRecord{}, service.ErrFlowNotFound
		}
		return service.FlowRecord{}, fmt.Errorf("oauth flow: find: %w", err)
	}
	for _, item := range strings.Fields(scope) {
		if item != "" {
			record.Scopes = append(record.Scopes, item)
		}
	}
	return record, nil
}
