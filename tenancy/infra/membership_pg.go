// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: 成员 PostgreSQL 仓储
// +----------------------------------------------------------------------
package infra

import (
	"context"
	"errors"
	"fmt"

	"github.com/darkerjoe/lioniam/platform/database"
	"github.com/darkerjoe/lioniam/tenancy/domain"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// MembershipStore 实现 MembershipRepository。
type MembershipStore struct {
	pool *pgxpool.Pool
}

// NewMembershipStore 创建成员仓储。
func NewMembershipStore(pool *pgxpool.Pool) *MembershipStore {
	return &MembershipStore{pool: pool}
}

// Create 创建成员关系。
func (s *MembershipStore) Create(ctx context.Context, membership domain.Membership) error {
	_, err := database.Conn(ctx, s.pool).Exec(ctx, `INSERT INTO memberships (id, tenant_id, user_id, status, is_home, joined_at, created_at, updated_at)
		VALUES ($1::uuid, $2::uuid, $3::uuid, $4, $5, $6, $7, $8)`,
		membership.ID, membership.TenantID, membership.UserID, membership.Status, membership.IsHome,
		membership.JoinedAt, membership.CreatedAt, membership.UpdatedAt)
	if err != nil {
		return fmt.Errorf("tenancy membership: create: %w", err)
	}
	return nil
}

func (s *MembershipStore) Update(ctx context.Context, membership domain.Membership) error {
	tag, err := database.Conn(ctx, s.pool).Exec(ctx, `UPDATE memberships SET status = $2, is_home = $3,
		joined_at = $4, updated_at = $5 WHERE id = $1::uuid`,
		membership.ID, membership.Status, membership.IsHome, membership.JoinedAt, membership.UpdatedAt)
	if err != nil {
		return fmt.Errorf("tenancy membership: update: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func (s *MembershipStore) List(ctx context.Context, tenantID string, limit, offset int) ([]domain.Membership, int64, error) {
	var total int64
	if err := database.Conn(ctx, s.pool).QueryRow(ctx, `SELECT COUNT(*) FROM memberships WHERE tenant_id = $1::uuid`,
		tenantID).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("tenancy membership: count: %w", err)
	}
	rows, err := database.Conn(ctx, s.pool).Query(ctx, `SELECT id::text, tenant_id::text, user_id::text, status, is_home,
		joined_at, created_at, updated_at FROM memberships WHERE tenant_id = $1::uuid
		ORDER BY created_at DESC, id DESC LIMIT $2 OFFSET $3`, tenantID, limit, offset)
	if err != nil {
		return nil, 0, fmt.Errorf("tenancy membership: list: %w", err)
	}
	defer rows.Close()
	var result []domain.Membership
	for rows.Next() {
		var membership domain.Membership
		if err := rows.Scan(&membership.ID, &membership.TenantID, &membership.UserID, &membership.Status,
			&membership.IsHome, &membership.JoinedAt, &membership.CreatedAt, &membership.UpdatedAt); err != nil {
			return nil, 0, fmt.Errorf("tenancy membership: scan: %w", err)
		}
		result = append(result, membership)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("tenancy membership: rows: %w", err)
	}
	return result, total, nil
}

// HasActiveMembership 判断用户是否有任意活跃成员关系。
func (s *MembershipStore) HasActiveMembership(ctx context.Context, userID string) (bool, error) {
	var exists bool
	err := database.Conn(ctx, s.pool).QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM memberships WHERE user_id = $1::uuid AND status = 'active'
	)`, userID).Scan(&exists)
	if err != nil {
		return false, fmt.Errorf("tenancy membership: has active: %w", err)
	}
	return exists, nil
}

// FindByTenantUser 查询指定租户/用户成员关系。
func (s *MembershipStore) FindByTenantUser(ctx context.Context, tenantID, userID string) (domain.Membership, error) {
	var membership domain.Membership
	err := database.Conn(ctx, s.pool).QueryRow(ctx, `SELECT id::text, tenant_id::text, user_id::text, status, is_home, joined_at, created_at, updated_at
		FROM memberships WHERE tenant_id = $1::uuid AND user_id = $2::uuid`, tenantID, userID).Scan(
		&membership.ID, &membership.TenantID, &membership.UserID, &membership.Status, &membership.IsHome,
		&membership.JoinedAt, &membership.CreatedAt, &membership.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.Membership{}, domain.ErrNotFound
		}
		return domain.Membership{}, fmt.Errorf("tenancy membership: find: %w", err)
	}
	return membership, nil
}
