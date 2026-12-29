// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: identity/infra 认证挑战 PostgreSQL 仓储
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

type AuthChallengeStore struct {
	pool *pgxpool.Pool
}

func NewAuthChallengeStore(pool *pgxpool.Pool) *AuthChallengeStore {
	return &AuthChallengeStore{pool: pool}
}

func (s *AuthChallengeStore) Create(ctx context.Context, challenge domain.AuthChallenge) error {
	_, err := database.Conn(ctx, s.pool).Exec(ctx, `INSERT INTO auth_challenges (
		id, purpose, method, driver, provider_id, application_id, request_id, user_id,
		identifier, challenge_hash, attempts, max_attempts, expires_at, consumed_at,
		metadata, created_at, updated_at
	) VALUES ($1::uuid, $2, $3, $4, $5::uuid, $6::uuid, $7, $8::uuid, $9, $10, $11, $12, $13, $14, $15, $16, $17)`,
		challenge.ID, challenge.Purpose, challenge.Method, challenge.Driver,
		nullString(challenge.ProviderID), nullString(challenge.ApplicationID), nullString(challenge.RequestID),
		nullString(challenge.UserID), nullString(challenge.Identifier), nullString(challenge.ChallengeHash),
		challenge.Attempts, challenge.MaxAttempts, challenge.ExpiresAt, challenge.ConsumedAt,
		nullJSON(challenge.Metadata), challenge.CreatedAt, challenge.UpdatedAt)
	if err != nil {
		return fmt.Errorf("identity challenge: create: %w", err)
	}
	return nil
}

func (s *AuthChallengeStore) Update(ctx context.Context, challenge domain.AuthChallenge) error {
	tag, err := database.Conn(ctx, s.pool).Exec(ctx, `UPDATE auth_challenges SET
		attempts = $2, consumed_at = $3, metadata = $4, updated_at = $5
		WHERE id = $1::uuid`,
		challenge.ID, challenge.Attempts, challenge.ConsumedAt, nullJSON(challenge.Metadata), challenge.UpdatedAt)
	if err != nil {
		return fmt.Errorf("identity challenge: update: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func (s *AuthChallengeStore) FindByID(ctx context.Context, id string) (domain.AuthChallenge, error) {
	var challenge domain.AuthChallenge
	var metadata string
	err := database.Conn(ctx, s.pool).QueryRow(ctx, `SELECT id::text, purpose, method, driver,
		COALESCE(provider_id::text, ''), COALESCE(application_id::text, ''), COALESCE(request_id, ''),
		COALESCE(user_id::text, ''), COALESCE(identifier, ''), COALESCE(challenge_hash, ''),
		attempts, max_attempts, expires_at, consumed_at, COALESCE(metadata, '{}'::jsonb)::text,
		created_at, updated_at
		FROM auth_challenges WHERE id = $1::uuid`, id).Scan(
		&challenge.ID, &challenge.Purpose, &challenge.Method, &challenge.Driver, &challenge.ProviderID,
		&challenge.ApplicationID, &challenge.RequestID, &challenge.UserID, &challenge.Identifier,
		&challenge.ChallengeHash, &challenge.Attempts, &challenge.MaxAttempts, &challenge.ExpiresAt,
		&challenge.ConsumedAt, &metadata, &challenge.CreatedAt, &challenge.UpdatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.AuthChallenge{}, domain.ErrNotFound
		}
		return domain.AuthChallenge{}, fmt.Errorf("identity challenge: find: %w", err)
	}
	challenge.Metadata = []byte(metadata)
	return challenge, nil
}

func (s *AuthChallengeStore) Consume(ctx context.Context, id string, now time.Time) error {
	tag, err := database.Conn(ctx, s.pool).Exec(ctx, `UPDATE auth_challenges
		SET consumed_at = $2, updated_at = $2
		WHERE id = $1::uuid AND consumed_at IS NULL AND expires_at > $2`, id, now)
	if err != nil {
		return fmt.Errorf("identity challenge: consume: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrNotFound
	}
	return nil
}
