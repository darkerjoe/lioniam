// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: OAuth 授权码 PostgreSQL 仓储（M3）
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

type CodeStore struct {
	pool *pgxpool.Pool
}

func NewCodeStore(pool *pgxpool.Pool) *CodeStore {
	return &CodeStore{pool: pool}
}

func (s *CodeStore) Create(ctx context.Context, code domain.AuthorizationCode) error {
	_, err := database.Conn(ctx, s.pool).Exec(ctx, `INSERT INTO authorization_codes (
		id, code_hash, app_id, user_id, session_id, redirect_uri, scope,
		code_challenge, code_challenge_method, nonce, auth_time, created_at, expires_at, consumed_at
	) VALUES ($1::uuid, $2, $3::uuid, $4::uuid, NULLIF($5, '')::uuid, $6, $7,
		$8, $9, NULLIF($10, ''), $11, $12, $13, $14)`,
		code.ID, code.CodeHash, code.AppID, code.UserID, code.SessionID, code.RedirectURI, code.Scope,
		code.CodeChallenge, code.CodeChallengeMethod, code.Nonce, code.AuthTime, code.CreatedAt, code.ExpiresAt, code.ConsumedAt)
	if err != nil {
		return fmt.Errorf("oauth code: create: %w", err)
	}
	return nil
}

func (s *CodeStore) Consume(ctx context.Context, codeHash string, now time.Time) (domain.AuthorizationCode, error) {
	var code domain.AuthorizationCode
	err := database.Conn(ctx, s.pool).QueryRow(ctx, `UPDATE authorization_codes SET consumed_at = $2
		WHERE code_hash = $1 AND consumed_at IS NULL AND expires_at > $2
		RETURNING id::text, code_hash, app_id::text, user_id::text, COALESCE(session_id::text, ''),
		redirect_uri, scope, code_challenge, code_challenge_method, COALESCE(nonce, ''), auth_time,
		created_at, expires_at, consumed_at`, codeHash, now).Scan(
		&code.ID, &code.CodeHash, &code.AppID, &code.UserID, &code.SessionID,
		&code.RedirectURI, &code.Scope, &code.CodeChallenge, &code.CodeChallengeMethod, &code.Nonce,
		&code.AuthTime, &code.CreatedAt, &code.ExpiresAt, &code.ConsumedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.AuthorizationCode{}, domain.ErrCodeNotFound
		}
		return domain.AuthorizationCode{}, fmt.Errorf("oauth code: consume: %w", err)
	}
	return code, nil
}
