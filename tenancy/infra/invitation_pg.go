// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: 邀请 PostgreSQL 仓储
// +----------------------------------------------------------------------
package infra

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/darkerjoe/lioniam/platform/database"
	"github.com/darkerjoe/lioniam/tenancy/domain"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// InvitationStore 实现 InvitationRepository。
type InvitationStore struct {
	pool *pgxpool.Pool
}

// NewInvitationStore 创建邀请仓储。
func NewInvitationStore(pool *pgxpool.Pool) *InvitationStore {
	return &InvitationStore{pool: pool}
}

// Create 创建邀请。
func (s *InvitationStore) Create(ctx context.Context, invitation domain.Invitation) error {
	_, err := database.Conn(ctx, s.pool).Exec(ctx, `INSERT INTO invitations (
		id, tenant_id, email, token_hash, status, invited_by_user_id, accepted_by_user_id,
		expires_at, created_at, accepted_at, revoked_at
	) VALUES ($1::uuid, $2::uuid, $3, $4, $5, NULLIF($6, '')::uuid, NULLIF($7, '')::uuid, $8, $9, $10, $11)`,
		invitation.ID, invitation.TenantID, invitation.Email, invitation.TokenHash, invitation.Status,
		invitation.InvitedByUserID, invitation.AcceptedByUserID, invitation.ExpiresAt, invitation.CreatedAt,
		invitation.AcceptedAt, invitation.RevokedAt)
	if err != nil {
		return fmt.Errorf("tenancy invitation: create: %w", err)
	}
	return nil
}

func (s *InvitationStore) FindByID(ctx context.Context, id string) (domain.Invitation, error) {
	var invitation domain.Invitation
	err := database.Conn(ctx, s.pool).QueryRow(ctx, `SELECT id::text, tenant_id::text, email, token_hash, status,
		COALESCE(invited_by_user_id::text, ''), COALESCE(accepted_by_user_id::text, ''), expires_at, created_at, accepted_at, revoked_at
		FROM invitations WHERE id = $1::uuid`, id).Scan(
		&invitation.ID, &invitation.TenantID, &invitation.Email, &invitation.TokenHash, &invitation.Status,
		&invitation.InvitedByUserID, &invitation.AcceptedByUserID, &invitation.ExpiresAt, &invitation.CreatedAt,
		&invitation.AcceptedAt, &invitation.RevokedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.Invitation{}, domain.ErrNotFound
		}
		return domain.Invitation{}, fmt.Errorf("tenancy invitation: find by id: %w", err)
	}
	return invitation, nil
}

func (s *InvitationStore) RoleIDs(ctx context.Context, invitationID string) ([]string, error) {
	rows, err := database.Conn(ctx, s.pool).Query(ctx, `SELECT role_id::text FROM invitation_roles
		WHERE invitation_id = $1::uuid ORDER BY role_id`, invitationID)
	if err != nil {
		return nil, fmt.Errorf("tenancy invitation: role ids: %w", err)
	}
	defer rows.Close()
	var result []string
	for rows.Next() {
		var roleID string
		if err := rows.Scan(&roleID); err != nil {
			return nil, fmt.Errorf("tenancy invitation: scan role id: %w", err)
		}
		result = append(result, roleID)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("tenancy invitation: role rows: %w", err)
	}
	return result, nil
}

func (s *InvitationStore) Revoke(ctx context.Context, tenantID, invitationID string, now time.Time) error {
	tag, err := database.Conn(ctx, s.pool).Exec(ctx, `UPDATE invitations SET status = 'revoked', revoked_at = $3
		WHERE id = $1::uuid AND tenant_id = $2::uuid AND status = 'pending'`, invitationID, tenantID, now)
	if err != nil {
		return fmt.Errorf("tenancy invitation: revoke: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrConflict
	}
	return nil
}

func (s *InvitationStore) List(ctx context.Context, tenantID, status string, limit, offset int) ([]domain.Invitation, int64, error) {
	where := `WHERE tenant_id = $1::uuid AND ($2 = '' OR status = $2)`
	var total int64
	if err := database.Conn(ctx, s.pool).QueryRow(ctx, `SELECT COUNT(*) FROM invitations `+where, tenantID, status).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("tenancy invitation: count: %w", err)
	}
	rows, err := database.Conn(ctx, s.pool).Query(ctx, `SELECT id::text, tenant_id::text, email, token_hash, status,
		COALESCE(invited_by_user_id::text, ''), COALESCE(accepted_by_user_id::text, ''), expires_at, created_at, accepted_at, revoked_at
		FROM invitations `+where+` ORDER BY created_at DESC, id DESC LIMIT $3 OFFSET $4`, tenantID, status, limit, offset)
	if err != nil {
		return nil, 0, fmt.Errorf("tenancy invitation: list: %w", err)
	}
	defer rows.Close()
	var result []domain.Invitation
	for rows.Next() {
		var invitation domain.Invitation
		if err := rows.Scan(&invitation.ID, &invitation.TenantID, &invitation.Email, &invitation.TokenHash, &invitation.Status,
			&invitation.InvitedByUserID, &invitation.AcceptedByUserID, &invitation.ExpiresAt, &invitation.CreatedAt,
			&invitation.AcceptedAt, &invitation.RevokedAt); err != nil {
			return nil, 0, fmt.Errorf("tenancy invitation: scan: %w", err)
		}
		result = append(result, invitation)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("tenancy invitation: rows: %w", err)
	}
	return result, total, nil
}

// FindPendingByTokenHash 查询有效待接受邀请。
func (s *InvitationStore) FindPendingByTokenHash(ctx context.Context, tokenHash string, now time.Time) (domain.Invitation, error) {
	var invitation domain.Invitation
	err := database.Conn(ctx, s.pool).QueryRow(ctx, `SELECT id::text, tenant_id::text, email, token_hash, status,
		COALESCE(invited_by_user_id::text, ''), COALESCE(accepted_by_user_id::text, ''), expires_at, created_at, accepted_at, revoked_at
		FROM invitations WHERE token_hash = $1 AND status = 'pending' AND expires_at > $2`, tokenHash, now).Scan(
		&invitation.ID, &invitation.TenantID, &invitation.Email, &invitation.TokenHash, &invitation.Status,
		&invitation.InvitedByUserID, &invitation.AcceptedByUserID, &invitation.ExpiresAt, &invitation.CreatedAt,
		&invitation.AcceptedAt, &invitation.RevokedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.Invitation{}, domain.ErrNotFound
		}
		return domain.Invitation{}, fmt.Errorf("tenancy invitation: find: %w", err)
	}
	return invitation, nil
}

// FindPendingByTenantEmail 查询租户下某邮箱的待接受邀请。
func (s *InvitationStore) FindPendingByTenantEmail(ctx context.Context, tenantID, email string) (domain.Invitation, error) {
	var invitation domain.Invitation
	err := database.Conn(ctx, s.pool).QueryRow(ctx, `SELECT id::text, tenant_id::text, email, token_hash, status,
		COALESCE(invited_by_user_id::text, ''), COALESCE(accepted_by_user_id::text, ''), expires_at, created_at, accepted_at, revoked_at
		FROM invitations WHERE tenant_id = $1::uuid AND email = $2 AND status = 'pending'`, tenantID, email).Scan(
		&invitation.ID, &invitation.TenantID, &invitation.Email, &invitation.TokenHash, &invitation.Status,
		&invitation.InvitedByUserID, &invitation.AcceptedByUserID, &invitation.ExpiresAt, &invitation.CreatedAt,
		&invitation.AcceptedAt, &invitation.RevokedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.Invitation{}, domain.ErrNotFound
		}
		return domain.Invitation{}, fmt.Errorf("tenancy invitation: find pending: %w", err)
	}
	return invitation, nil
}

// CreateRoleLinks 写入邀请目标角色。
func (s *InvitationStore) CreateRoleLinks(ctx context.Context, invitationID string, roleIDs []string) error {
	for _, roleID := range roleIDs {
		if _, err := database.Conn(ctx, s.pool).Exec(ctx, `INSERT INTO invitation_roles (invitation_id, role_id)
			VALUES ($1::uuid, $2::uuid) ON CONFLICT DO NOTHING`, invitationID, roleID); err != nil {
			return fmt.Errorf("tenancy invitation: create role link: %w", err)
		}
	}
	return nil
}

// Accept 将待接受邀请标记为已接受。
func (s *InvitationStore) Accept(ctx context.Context, invitationID, userID string, now time.Time) error {
	tag, err := database.Conn(ctx, s.pool).Exec(ctx, `UPDATE invitations
		SET status = 'accepted', accepted_by_user_id = $2::uuid, accepted_at = $3
		WHERE id = $1::uuid AND status = 'pending'`, invitationID, userID, now)
	if err != nil {
		return fmt.Errorf("tenancy invitation: accept: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrNotFound
	}
	return nil
}
