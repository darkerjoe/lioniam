// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: identity/infra 认证 provider 配置 PostgreSQL 仓储
// +----------------------------------------------------------------------
package infra

import (
	"context"
	"errors"
	"fmt"

	"github.com/darkerjoe/lioniam/identity/domain"
	"github.com/darkerjoe/lioniam/platform/database"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type AuthProviderStore struct {
	pool *pgxpool.Pool
}

func NewAuthProviderStore(pool *pgxpool.Pool) *AuthProviderStore {
	return &AuthProviderStore{pool: pool}
}

func (s *AuthProviderStore) FindByID(ctx context.Context, id string) (domain.AuthProvider, error) {
	return s.scanOne(ctx, `SELECT `+authProviderColumns+` FROM auth_providers WHERE id = $1::uuid`, id)
}

func (s *AuthProviderStore) FindByKey(ctx context.Context, key string) (domain.AuthProvider, error) {
	return s.scanOne(ctx, `SELECT `+authProviderColumns+` FROM auth_providers WHERE key = $1`, key)
}

func (s *AuthProviderStore) ListEnabled(ctx context.Context, applicationID, method string) ([]domain.AuthProvider, error) {
	rows, err := database.Conn(ctx, s.pool).Query(ctx, `SELECT `+authProviderColumns+`
		FROM auth_providers
		WHERE enabled = TRUE
		  AND ($1 = '' OR method = $1)
		  AND (application_id = NULLIF($2, '')::uuid OR application_id IS NULL)
		ORDER BY (application_id IS NOT NULL) DESC, key`, method, applicationID)
	if err != nil {
		return nil, fmt.Errorf("identity provider: list: %w", err)
	}
	defer rows.Close()
	var result []domain.AuthProvider
	for rows.Next() {
		provider, err := scanAuthProvider(rows)
		if err != nil {
			return nil, fmt.Errorf("identity provider: scan: %w", err)
		}
		result = append(result, provider)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("identity provider: rows: %w", err)
	}
	return result, nil
}

const authProviderColumns = `id::text, key, method, driver, channel,
	COALESCE(application_id::text, ''), identity_space, COALESCE(config, '{}'::jsonb)::text,
	COALESCE(secret_refs, '{}'::jsonb)::text, enabled, created_at, updated_at`

func (s *AuthProviderStore) scanOne(ctx context.Context, query string, args ...any) (domain.AuthProvider, error) {
	provider, err := scanAuthProvider(database.Conn(ctx, s.pool).QueryRow(ctx, query, args...))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.AuthProvider{}, domain.ErrNotFound
		}
		return domain.AuthProvider{}, fmt.Errorf("identity provider: find: %w", err)
	}
	return provider, nil
}

func scanAuthProvider(row interface{ Scan(...any) error }) (domain.AuthProvider, error) {
	var provider domain.AuthProvider
	var configJSON, secretRefsJSON string
	if err := row.Scan(&provider.ID, &provider.Key, &provider.Method, &provider.Driver,
		&provider.Channel, &provider.ApplicationID, &provider.IdentitySpace, &configJSON,
		&secretRefsJSON, &provider.Enabled, &provider.CreatedAt, &provider.UpdatedAt); err != nil {
		return domain.AuthProvider{}, err
	}
	provider.Config = []byte(configJSON)
	provider.SecretRefs = []byte(secretRefsJSON)
	return provider, nil
}
