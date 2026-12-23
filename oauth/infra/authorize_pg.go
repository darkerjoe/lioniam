// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: OAuth 授权请求 PostgreSQL 仓储（M3）
// +----------------------------------------------------------------------
package infra

import (
	"context"
	"errors"
	"fmt"

	"github.com/darkerjoe/lioniam/oauth/domain"
	"github.com/darkerjoe/lioniam/platform/database"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type AuthorizeStore struct {
	pool *pgxpool.Pool
}

func NewAuthorizeStore(pool *pgxpool.Pool) *AuthorizeStore {
	return &AuthorizeStore{pool: pool}
}

func (s *AuthorizeStore) Create(ctx context.Context, request domain.AuthorizeRequest) error {
	_, err := database.Conn(ctx, s.pool).Exec(ctx, `INSERT INTO oauth_authorize_requests (
		id, app_id, redirect_uri, scope, state, nonce, code_challenge, code_challenge_method,
		user_id, session_id, status, error_code, created_at, expires_at, completed_at, claims
	) VALUES ($1::uuid, $2::uuid, $3, $4, NULLIF($5, ''), NULLIF($6, ''), $7, $8,
		NULLIF($9, '')::uuid, NULLIF($10, '')::uuid, $11, NULLIF($12, ''), $13, $14, $15, $16)`,
		request.ID, request.AppID, request.RedirectURI, request.Scope, request.State, request.Nonce,
		request.CodeChallenge, request.CodeChallengeMethod, request.UserID, request.SessionID,
		request.Status, request.ErrorCode, request.CreatedAt, request.ExpiresAt, request.CompletedAt, request.Claims)
	if err != nil {
		return fmt.Errorf("oauth authorize: create: %w", err)
	}
	return nil
}

func (s *AuthorizeStore) FindByID(ctx context.Context, id string) (domain.AuthorizeRequest, error) {
	var request domain.AuthorizeRequest
	err := database.Conn(ctx, s.pool).QueryRow(ctx, `SELECT id::text, app_id::text, redirect_uri, scope,
		COALESCE(state, ''), COALESCE(nonce, ''), code_challenge, code_challenge_method,
		COALESCE(user_id::text, ''), COALESCE(session_id::text, ''), status, COALESCE(error_code, ''),
		created_at, expires_at, completed_at, COALESCE(claims, '')
		FROM oauth_authorize_requests WHERE id = $1::uuid`, id).Scan(
		&request.ID, &request.AppID, &request.RedirectURI, &request.Scope,
		&request.State, &request.Nonce, &request.CodeChallenge, &request.CodeChallengeMethod,
		&request.UserID, &request.SessionID, &request.Status, &request.ErrorCode,
		&request.CreatedAt, &request.ExpiresAt, &request.CompletedAt, &request.Claims,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.AuthorizeRequest{}, domain.ErrAuthorizeRequestNotFound
		}
		return domain.AuthorizeRequest{}, fmt.Errorf("oauth authorize: find: %w", err)
	}
	return request, nil
}

func (s *AuthorizeStore) Update(ctx context.Context, request domain.AuthorizeRequest) error {
	tag, err := database.Conn(ctx, s.pool).Exec(ctx, `UPDATE oauth_authorize_requests SET
		user_id = NULLIF($2, '')::uuid, session_id = NULLIF($3, '')::uuid, status = $4,
		error_code = NULLIF($5, ''), completed_at = $6
		WHERE id = $1::uuid`, request.ID, request.UserID, request.SessionID, request.Status,
		request.ErrorCode, request.CompletedAt)
	if err != nil {
		return fmt.Errorf("oauth authorize: update: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrAuthorizeRequestNotFound
	}
	return nil
}
