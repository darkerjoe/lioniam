// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: identity/infra 身份别名 PostgreSQL 仓储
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

type IdentityAliasStore struct {
	pool *pgxpool.Pool
}

func NewIdentityAliasStore(pool *pgxpool.Pool) *IdentityAliasStore {
	return &IdentityAliasStore{pool: pool}
}

func (s *IdentityAliasStore) Create(ctx context.Context, alias domain.IdentityAlias) error {
	_, err := database.Conn(ctx, s.pool).Exec(ctx, `INSERT INTO identity_aliases (
		id, user_id, authenticator_id, namespace, alias_type, alias_value, verified_at, created_at, updated_at
	) VALUES ($1::uuid, $2::uuid, $3::uuid, $4, $5, $6, $7, $8, $9)`,
		alias.ID, alias.UserID, nullString(alias.AuthenticatorID), alias.Namespace, alias.AliasType,
		alias.AliasValue, alias.VerifiedAt, alias.CreatedAt, alias.UpdatedAt)
	if err != nil {
		if isUniqueViolation(err) {
			return domain.ErrAuthnConflict
		}
		return fmt.Errorf("identity alias: create: %w", err)
	}
	return nil
}

func (s *IdentityAliasStore) FindByKey(ctx context.Context, namespace, aliasType, value string) (domain.IdentityAlias, error) {
	var alias domain.IdentityAlias
	err := database.Conn(ctx, s.pool).QueryRow(ctx, `SELECT id::text, user_id::text,
		COALESCE(authenticator_id::text, ''), namespace, alias_type, alias_value, verified_at, created_at, updated_at
		FROM identity_aliases WHERE namespace = $1 AND alias_type = $2 AND alias_value = $3`,
		namespace, aliasType, value).Scan(&alias.ID, &alias.UserID, &alias.AuthenticatorID,
		&alias.Namespace, &alias.AliasType, &alias.AliasValue, &alias.VerifiedAt, &alias.CreatedAt, &alias.UpdatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.IdentityAlias{}, domain.ErrNotFound
		}
		return domain.IdentityAlias{}, fmt.Errorf("identity alias: find: %w", err)
	}
	return alias, nil
}

func (s *IdentityAliasStore) FindByUserID(ctx context.Context, userID string) ([]domain.IdentityAlias, error) {
	rows, err := database.Conn(ctx, s.pool).Query(ctx, `SELECT id::text, user_id::text,
		COALESCE(authenticator_id::text, ''), namespace, alias_type, alias_value, verified_at, created_at, updated_at
		FROM identity_aliases WHERE user_id = $1::uuid ORDER BY created_at`, userID)
	if err != nil {
		return nil, fmt.Errorf("identity alias: list: %w", err)
	}
	defer rows.Close()
	var result []domain.IdentityAlias
	for rows.Next() {
		var alias domain.IdentityAlias
		if err := rows.Scan(&alias.ID, &alias.UserID, &alias.AuthenticatorID, &alias.Namespace,
			&alias.AliasType, &alias.AliasValue, &alias.VerifiedAt, &alias.CreatedAt, &alias.UpdatedAt); err != nil {
			return nil, fmt.Errorf("identity alias: scan: %w", err)
		}
		result = append(result, alias)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("identity alias: rows: %w", err)
	}
	return result, nil
}

func (s *IdentityAliasStore) Delete(ctx context.Context, id string) error {
	_, err := database.Conn(ctx, s.pool).Exec(ctx, `DELETE FROM identity_aliases WHERE id = $1::uuid`, id)
	if err != nil {
		return fmt.Errorf("identity alias: delete: %w", err)
	}
	return nil
}
