// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: OAuth 刷新令牌 PostgreSQL 仓储（M3）
// +----------------------------------------------------------------------
package infra

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/darkerjoe/lioniam/oauth/domain"
	"github.com/darkerjoe/lioniam/platform/database"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type RefreshStore struct {
	pool *pgxpool.Pool
}

func NewRefreshStore(pool *pgxpool.Pool) *RefreshStore {
	return &RefreshStore{pool: pool}
}

func (s *RefreshStore) Create(ctx context.Context, token domain.RefreshToken) error {
	_, err := database.Conn(ctx, s.pool).Exec(ctx, `INSERT INTO refresh_tokens (
		id, token_hash, family_id, app_id, user_id, session_id, code_id, scope, auth_time, created_at, expires_at,
		rotated_at, replaced_by_id, revoked_at, revoke_reason
	) VALUES ($1::uuid, $2, $3::uuid, $4::uuid, $5::uuid, NULLIF($6, '')::uuid, NULLIF($7, '')::uuid,
		$8, $9, $10, $11, $12, NULLIF($13, '')::uuid, $14, NULLIF($15, ''))`,
		token.ID, token.TokenHash, token.FamilyID, token.AppID, token.UserID, token.SessionID, token.CodeID,
		token.Scope, token.AuthTime, token.CreatedAt, token.ExpiresAt, token.RotatedAt, token.ReplacedByID,
		token.RevokedAt, token.RevokeReason)
	if err != nil {
		return fmt.Errorf("oauth refresh: create: %w", err)
	}
	return nil
}

func (s *RefreshStore) FindByHash(ctx context.Context, tokenHash string) (domain.RefreshToken, error) {
	var token domain.RefreshToken
	err := database.Conn(ctx, s.pool).QueryRow(ctx, `SELECT id::text, token_hash, family_id::text,
		app_id::text, user_id::text, COALESCE(session_id::text, ''), COALESCE(code_id::text, ''), scope, auth_time, created_at, expires_at,
		rotated_at, COALESCE(replaced_by_id::text, ''), revoked_at, COALESCE(revoke_reason, '')
		FROM refresh_tokens WHERE token_hash = $1`, tokenHash).Scan(
		&token.ID, &token.TokenHash, &token.FamilyID, &token.AppID, &token.UserID, &token.SessionID, &token.CodeID,
		&token.Scope, &token.AuthTime, &token.CreatedAt, &token.ExpiresAt, &token.RotatedAt, &token.ReplacedByID,
		&token.RevokedAt, &token.RevokeReason,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.RefreshToken{}, domain.ErrRefreshTokenNotFound
		}
		return domain.RefreshToken{}, fmt.Errorf("oauth refresh: find: %w", err)
	}
	return token, nil
}

func (s *RefreshStore) Rotate(ctx context.Context, oldID, newID string, now time.Time) error {
	tag, err := database.Conn(ctx, s.pool).Exec(ctx, `UPDATE refresh_tokens SET rotated_at = $2, replaced_by_id = $3::uuid
		WHERE id = $1::uuid AND rotated_at IS NULL AND revoked_at IS NULL`, oldID, now, newID)
	if err != nil {
		return fmt.Errorf("oauth refresh: rotate: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrRefreshTokenNotFound
	}
	return nil
}

func (s *RefreshStore) RevokeFamily(ctx context.Context, familyID, reason string, now time.Time) error {
	_, err := database.Conn(ctx, s.pool).Exec(ctx, `UPDATE refresh_tokens SET revoked_at = $2, revoke_reason = $3
		WHERE family_id = $1::uuid AND revoked_at IS NULL`, familyID, now, reason)
	if err != nil {
		return fmt.Errorf("oauth refresh: revoke family: %w", err)
	}
	return nil
}

func (s *RefreshStore) RevokeBySessionID(ctx context.Context, sessionID, reason string, now time.Time) error {
	_, err := database.Conn(ctx, s.pool).Exec(ctx, `UPDATE refresh_tokens SET revoked_at = $2, revoke_reason = $3
		WHERE session_id = $1::uuid AND revoked_at IS NULL`, sessionID, now, reason)
	if err != nil {
		return fmt.Errorf("oauth refresh: revoke session: %w", err)
	}
	return nil
}

func (s *RefreshStore) RevokeByCodeID(ctx context.Context, codeID, reason string, now time.Time) error {
	_, err := database.Conn(ctx, s.pool).Exec(ctx, `UPDATE refresh_tokens SET revoked_at = $2, revoke_reason = $3
		WHERE code_id = $1::uuid AND revoked_at IS NULL`, codeID, now, reason)
	if err != nil {
		return fmt.Errorf("oauth refresh: revoke code: %w", err)
	}
	return nil
}

func (s *RefreshStore) RevokeByUserID(ctx context.Context, userID, reason string, now time.Time) error {
	_, err := database.Conn(ctx, s.pool).Exec(ctx, `UPDATE refresh_tokens SET revoked_at = $2, revoke_reason = $3
		WHERE user_id = $1::uuid AND revoked_at IS NULL`, userID, now, reason)
	if err != nil {
		return fmt.Errorf("oauth refresh: revoke user: %w", err)
	}
	return nil
}
