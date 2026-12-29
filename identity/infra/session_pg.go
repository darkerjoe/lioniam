// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: 会话 PostgreSQL 仓储
// +----------------------------------------------------------------------
package infra

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/darkerjoe/lioniam/identity/domain"
	"github.com/darkerjoe/lioniam/platform/database"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// SessionStore 实现 SessionRepository。
type SessionStore struct {
	pool *pgxpool.Pool
}

// NewSessionStore 创建会话仓储。
func NewSessionStore(pool *pgxpool.Pool) *SessionStore {
	return &SessionStore{pool: pool}
}

// Create 写入会话。
func (s *SessionStore) Create(ctx context.Context, session domain.Session) error {
	_, err := database.Conn(ctx, s.pool).Exec(ctx, `INSERT INTO sessions (
		id, token_hash, user_id, auth_method, auth_provider, authenticated_at, created_at, last_seen_at,
		idle_expires_at, absolute_expires_at, revoked_at, revoke_reason, ip, user_agent
	) VALUES ($1::uuid, $2, $3::uuid, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13::inet, $14)`,
		session.ID, session.TokenHash, session.UserID, nullString(session.AuthMethod), nullString(session.AuthProvider),
		session.AuthenticatedAt, session.CreatedAt, session.LastSeenAt,
		session.IdleExpiresAt, session.AbsoluteExpiresAt, session.RevokedAt, nullString(session.RevokeReason),
		nullString(session.IP), nullString(session.UserAgent))
	if err != nil {
		return fmt.Errorf("identity session: create: %w", err)
	}
	return nil
}

// FindActiveByTokenHash 查找未撤销且未过期的会话。
func (s *SessionStore) FindActiveByTokenHash(ctx context.Context, tokenHash string, now time.Time) (domain.Session, error) {
	var session domain.Session
	err := database.Conn(ctx, s.pool).QueryRow(ctx, `SELECT
		id::text, token_hash, user_id::text, COALESCE(auth_method, ''), COALESCE(auth_provider, ''),
		authenticated_at, created_at, last_seen_at,
		idle_expires_at, absolute_expires_at, revoked_at, COALESCE(revoke_reason, ''),
		COALESCE(ip::text, ''), COALESCE(user_agent, '')
		FROM sessions WHERE token_hash = $1 AND revoked_at IS NULL AND idle_expires_at > $2 AND absolute_expires_at > $2`,
		tokenHash, now).Scan(
		&session.ID, &session.TokenHash, &session.UserID, &session.AuthMethod, &session.AuthProvider,
		&session.AuthenticatedAt, &session.CreatedAt,
		&session.LastSeenAt, &session.IdleExpiresAt, &session.AbsoluteExpiresAt, &session.RevokedAt,
		&session.RevokeReason, &session.IP, &session.UserAgent,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.Session{}, domain.ErrNotFound
		}
		return domain.Session{}, fmt.Errorf("identity session: find: %w", err)
	}
	return session, nil
}

// Touch 更新会话最近活动时间和空闲过期时间。
func (s *SessionStore) Touch(ctx context.Context, id string, lastSeen, idleExpiresAt time.Time) error {
	_, err := database.Conn(ctx, s.pool).Exec(ctx, `UPDATE sessions SET last_seen_at = $2, idle_expires_at = $3 WHERE id = $1::uuid`,
		id, lastSeen, idleExpiresAt)
	if err != nil {
		return fmt.Errorf("identity session: touch: %w", err)
	}
	return nil
}

// Revoke 撤销单个会话。
func (s *SessionStore) Revoke(ctx context.Context, id, reason string, at time.Time) error {
	_, err := database.Conn(ctx, s.pool).Exec(ctx, `UPDATE sessions SET revoked_at = $2, revoke_reason = $3 WHERE id = $1::uuid AND revoked_at IS NULL`,
		id, at, reason)
	if err != nil {
		return fmt.Errorf("identity session: revoke: %w", err)
	}
	return nil
}

// RevokeByUserID 撤销用户全部未撤销会话。
func (s *SessionStore) RevokeByUserID(ctx context.Context, userID, reason string, at time.Time) error {
	_, err := database.Conn(ctx, s.pool).Exec(ctx, `UPDATE sessions SET revoked_at = $2, revoke_reason = $3 WHERE user_id = $1::uuid AND revoked_at IS NULL`,
		userID, at, reason)
	if err != nil {
		return fmt.Errorf("identity session: revoke user sessions: %w", err)
	}
	return nil
}
