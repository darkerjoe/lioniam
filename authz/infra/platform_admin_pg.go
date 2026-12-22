// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: 平台管理员 PostgreSQL 仓储（M2 引导/审核）
// +----------------------------------------------------------------------
package infra

import (
	"context"
	"fmt"

	"github.com/darkerjoe/lioniam/platform/database"
	"github.com/jackc/pgx/v5/pgxpool"
)

// PlatformAdminStore 管理 platform_admins 授权记录。
type PlatformAdminStore struct {
	pool *pgxpool.Pool
}

// NewPlatformAdminStore 创建平台管理员仓储。
func NewPlatformAdminStore(pool *pgxpool.Pool) *PlatformAdminStore {
	return &PlatformAdminStore{pool: pool}
}

// Grant 授予平台管理员身份；已存在时保持幂等。
func (s *PlatformAdminStore) Grant(ctx context.Context, userID, grantedBy string) error {
	_, err := database.Conn(ctx, s.pool).Exec(ctx, `INSERT INTO platform_admins (user_id, granted_by_user_id, created_at)
		VALUES ($1::uuid, NULLIF($2, '')::uuid, now()) ON CONFLICT (user_id) DO NOTHING`, userID, grantedBy)
	if err != nil {
		return fmt.Errorf("authz platform admin: grant: %w", err)
	}
	return nil
}

// IsPlatformAdmin 判断用户是否为平台管理员。
func (s *PlatformAdminStore) IsPlatformAdmin(ctx context.Context, userID string) (bool, error) {
	var exists bool
	err := database.Conn(ctx, s.pool).QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM platform_admins WHERE user_id = $1::uuid
	)`, userID).Scan(&exists)
	if err != nil {
		return false, fmt.Errorf("authz platform admin: check: %w", err)
	}
	return exists, nil
}
