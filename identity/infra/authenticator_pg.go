// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: identity/infra 通用认证器 PostgreSQL 仓储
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
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

type AuthenticatorStore struct {
	pool *pgxpool.Pool
}

func NewAuthenticatorStore(pool *pgxpool.Pool) *AuthenticatorStore {
	return &AuthenticatorStore{pool: pool}
}

func (s *AuthenticatorStore) Create(ctx context.Context, authenticator domain.Authenticator) error {
	_, err := database.Conn(ctx, s.pool).Exec(ctx, `INSERT INTO authenticators (
		id, user_id, method, driver, provider_id, subject, identifier, secret_hash,
		verified_at, status, metadata, created_at, updated_at, last_used_at
	) VALUES ($1::uuid, $2::uuid, $3, $4, $5::uuid, $6, $7, $8, $9, $10, $11, $12, $13, $14)`,
		authenticator.ID, authenticator.UserID, authenticator.Method, authenticator.Driver,
		nullString(authenticator.ProviderID), authenticator.Subject, nullString(authenticator.Identifier),
		nullString(authenticator.SecretHash), authenticator.VerifiedAt, authenticator.Status,
		nullJSON(authenticator.Metadata), authenticator.CreatedAt, authenticator.UpdatedAt, authenticator.LastUsedAt)
	if err != nil {
		if isUniqueViolation(err) {
			return domain.ErrAuthnConflict
		}
		return fmt.Errorf("identity authenticator: create: %w", err)
	}
	return nil
}

func (s *AuthenticatorStore) Update(ctx context.Context, authenticator domain.Authenticator) error {
	tag, err := database.Conn(ctx, s.pool).Exec(ctx, `UPDATE authenticators SET
		method = $2, driver = $3, provider_id = $4::uuid, subject = $5, identifier = $6,
		secret_hash = $7, verified_at = $8, status = $9, metadata = $10,
		updated_at = $11, last_used_at = $12
		WHERE id = $1::uuid`,
		authenticator.ID, authenticator.Method, authenticator.Driver, nullString(authenticator.ProviderID),
		authenticator.Subject, nullString(authenticator.Identifier), nullString(authenticator.SecretHash),
		authenticator.VerifiedAt, authenticator.Status, nullJSON(authenticator.Metadata),
		authenticator.UpdatedAt, authenticator.LastUsedAt)
	if err != nil {
		if isUniqueViolation(err) {
			return domain.ErrAuthnConflict
		}
		return fmt.Errorf("identity authenticator: update: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func (s *AuthenticatorStore) FindByID(ctx context.Context, id string) (domain.Authenticator, error) {
	return s.scanOne(ctx, `SELECT `+authenticatorColumns+` FROM authenticators WHERE id = $1::uuid`, id)
}

func (s *AuthenticatorStore) FindByUserID(ctx context.Context, userID string) ([]domain.Authenticator, error) {
	rows, err := database.Conn(ctx, s.pool).Query(ctx, `SELECT `+authenticatorColumns+`
		FROM authenticators WHERE user_id = $1::uuid ORDER BY created_at`, userID)
	if err != nil {
		return nil, fmt.Errorf("identity authenticator: list: %w", err)
	}
	defer rows.Close()
	return scanAuthenticators(rows)
}

func (s *AuthenticatorStore) Revoke(ctx context.Context, id, reason string, now time.Time) error {
	_, err := database.Conn(ctx, s.pool).Exec(ctx, `UPDATE authenticators
		SET status = $2, updated_at = $3, metadata = jsonb_set(COALESCE(metadata, '{}'::jsonb), '{revoke_reason}', to_jsonb($4::text), true)
		WHERE id = $1::uuid`, id, domain.AuthenticatorRevoked, now, reason)
	if err != nil {
		return fmt.Errorf("identity authenticator: revoke: %w", err)
	}
	return nil
}

const authenticatorColumns = `id::text, user_id::text, method, driver,
	COALESCE(provider_id::text, ''), subject, COALESCE(identifier, ''), COALESCE(secret_hash, ''),
	verified_at, status, COALESCE(metadata, '{}'::jsonb)::text, created_at, updated_at, last_used_at`

type authenticatorScanner interface {
	Scan(dest ...any) error
}

func scanAuthenticator(row authenticatorScanner) (domain.Authenticator, error) {
	var auth domain.Authenticator
	var metadata string
	if err := row.Scan(&auth.ID, &auth.UserID, &auth.Method, &auth.Driver, &auth.ProviderID,
		&auth.Subject, &auth.Identifier, &auth.SecretHash, &auth.VerifiedAt, &auth.Status,
		&metadata, &auth.CreatedAt, &auth.UpdatedAt, &auth.LastUsedAt); err != nil {
		return domain.Authenticator{}, err
	}
	auth.Metadata = []byte(metadata)
	return auth, nil
}

func (s *AuthenticatorStore) scanOne(ctx context.Context, query string, args ...any) (domain.Authenticator, error) {
	auth, err := scanAuthenticator(database.Conn(ctx, s.pool).QueryRow(ctx, query, args...))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.Authenticator{}, domain.ErrNotFound
		}
		return domain.Authenticator{}, fmt.Errorf("identity authenticator: find: %w", err)
	}
	return auth, nil
}

func scanAuthenticators(rows pgx.Rows) ([]domain.Authenticator, error) {
	var result []domain.Authenticator
	for rows.Next() {
		auth, err := scanAuthenticator(rows)
		if err != nil {
			return nil, fmt.Errorf("identity authenticator: scan: %w", err)
		}
		result = append(result, auth)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("identity authenticator: rows: %w", err)
	}
	return result, nil
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}
