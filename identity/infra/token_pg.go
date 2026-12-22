// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: 一次性令牌 PostgreSQL 仓储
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

// TokenStore 实现 TokenRepository。
type TokenStore struct {
	pool *pgxpool.Pool
}

// NewTokenStore 创建一次性令牌仓储。
func NewTokenStore(pool *pgxpool.Pool) *TokenStore {
	return &TokenStore{pool: pool}
}

// Create 写入一次性令牌。
func (s *TokenStore) Create(ctx context.Context, token domain.OneTimeToken) error {
	_, err := database.Conn(ctx, s.pool).Exec(ctx, `INSERT INTO one_time_tokens (
		id, purpose, token_hash, subject_type, subject_id, created_by_user_id, created_at, expires_at, consumed_at, metadata
	) VALUES ($1::uuid, $2, $3, $4, $5::uuid, $6, $7, $8, $9, $10)`,
		token.ID, token.Purpose, token.TokenHash, token.SubjectType, token.SubjectID, nullString(token.CreatedByUserID),
		token.CreatedAt, token.ExpiresAt, token.ConsumedAt, nullJSON(token.Metadata))
	if err != nil {
		return fmt.Errorf("identity token: create: %w", err)
	}
	return nil
}

// Consume 原子消费有效令牌。
func (s *TokenStore) Consume(ctx context.Context, tokenHash string, purpose domain.TokenPurpose, now time.Time) (domain.OneTimeToken, error) {
	var token domain.OneTimeToken
	var metadata []byte
	err := database.Conn(ctx, s.pool).QueryRow(ctx, `UPDATE one_time_tokens
		SET consumed_at = $3
		WHERE token_hash = $1 AND purpose = $2 AND consumed_at IS NULL AND expires_at > $3
		RETURNING id::text, purpose, token_hash, subject_type, subject_id::text,
			COALESCE(created_by_user_id::text, ''), created_at, expires_at, consumed_at, metadata`,
		tokenHash, purpose, now).Scan(
		&token.ID, &token.Purpose, &token.TokenHash, &token.SubjectType, &token.SubjectID,
		&token.CreatedByUserID, &token.CreatedAt, &token.ExpiresAt, &token.ConsumedAt, &metadata,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.OneTimeToken{}, domain.ErrNotFound
		}
		return domain.OneTimeToken{}, fmt.Errorf("identity token: consume: %w", err)
	}
	token.Metadata = metadata
	return token, nil
}

// InvalidateBySubject 使某主体某用途的未消费令牌全部失效。
func (s *TokenStore) InvalidateBySubject(ctx context.Context, subjectType domain.TokenSubjectType, subjectID string, purpose domain.TokenPurpose, now time.Time) error {
	_, err := database.Conn(ctx, s.pool).Exec(ctx, `UPDATE one_time_tokens SET consumed_at = $4
		WHERE subject_type = $1 AND subject_id = $2::uuid AND purpose = $3 AND consumed_at IS NULL`,
		subjectType, subjectID, purpose, now)
	if err != nil {
		return fmt.Errorf("identity token: invalidate: %w", err)
	}
	return nil
}

func nullJSON(value []byte) any {
	if len(value) == 0 {
		return nil
	}
	return value
}
