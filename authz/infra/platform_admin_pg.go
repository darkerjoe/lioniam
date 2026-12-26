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

	"github.com/darkerjoe/lioniam/authz/domain"
	"github.com/darkerjoe/lioniam/platform/database"
	"github.com/jackc/pgx/v5"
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

func (s *PlatformAdminStore) Revoke(ctx context.Context, userID string) error {
	tag, err := database.Conn(ctx, s.pool).Exec(ctx, `DELETE FROM platform_admins WHERE user_id = $1::uuid`, userID)
	if err != nil {
		return fmt.Errorf("authz platform admin: revoke: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func (s *PlatformAdminStore) Count(ctx context.Context) (int64, error) {
	var total int64
	if err := database.Conn(ctx, s.pool).QueryRow(ctx, `SELECT COUNT(*) FROM platform_admins`).Scan(&total); err != nil {
		return 0, fmt.Errorf("authz platform admin: count: %w", err)
	}
	return total, nil
}

func (s *PlatformAdminStore) List(ctx context.Context, limit, offset int) ([]domain.PlatformAdmin, int64, error) {
	total, err := s.Count(ctx)
	if err != nil {
		return nil, 0, err
	}
	rows, err := database.Conn(ctx, s.pool).Query(ctx, `SELECT pa.user_id::text, COALESCE(pa.granted_by_user_id::text, ''),
		pa.created_at, u.display_name, u.email
		FROM platform_admins pa JOIN users u ON u.id = pa.user_id
		ORDER BY pa.created_at DESC, pa.user_id DESC LIMIT $1 OFFSET $2`, limit, offset)
	if err != nil {
		return nil, 0, fmt.Errorf("authz platform admin: list: %w", err)
	}
	defer rows.Close()
	var result []domain.PlatformAdmin
	for rows.Next() {
		var item domain.PlatformAdmin
		if err := rows.Scan(&item.UserID, &item.GrantedByUserID, &item.CreatedAt, &item.DisplayName, &item.Email); err != nil {
			return nil, 0, fmt.Errorf("authz platform admin: scan: %w", err)
		}
		result = append(result, item)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("authz platform admin: rows: %w", err)
	}
	return result, total, nil
}

// FindByUserID loads one platform-admin view for the read-side DAO.
func (s *PlatformAdminStore) FindByUserID(ctx context.Context, userID string) (domain.PlatformAdmin, error) {
	var item domain.PlatformAdmin
	err := database.Conn(ctx, s.pool).QueryRow(ctx, `SELECT pa.user_id::text, COALESCE(pa.granted_by_user_id::text, ''),
		pa.created_at, u.display_name, u.email
		FROM platform_admins pa JOIN users u ON u.id = pa.user_id
		WHERE pa.user_id = $1::uuid`, userID).Scan(&item.UserID, &item.GrantedByUserID, &item.CreatedAt, &item.DisplayName, &item.Email)
	if err != nil {
		if err == pgx.ErrNoRows {
			return domain.PlatformAdmin{}, domain.ErrNotFound
		}
		return domain.PlatformAdmin{}, fmt.Errorf("authz platform admin: find: %w", err)
	}
	return item, nil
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
