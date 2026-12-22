// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: 凭据 PostgreSQL 仓储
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

// CredentialStore 实现 CredentialRepository。
type CredentialStore struct {
	pool *pgxpool.Pool
}

// NewCredentialStore 创建凭据仓储。
func NewCredentialStore(pool *pgxpool.Pool) *CredentialStore {
	return &CredentialStore{pool: pool}
}

// FindByUserID 查询用户指定类型凭据。
func (s *CredentialStore) FindByUserID(ctx context.Context, userID, credentialType string) (domain.Credential, error) {
	var credential domain.Credential
	err := database.Conn(ctx, s.pool).QueryRow(ctx, `SELECT id::text, user_id::text, type, secret_hash, status, created_at, updated_at, revoked_at
		FROM credentials WHERE user_id = $1::uuid AND type = $2`, userID, credentialType).Scan(
		&credential.ID, &credential.UserID, &credential.Type, &credential.SecretHash,
		&credential.Status, &credential.CreatedAt, &credential.UpdatedAt, &credential.RevokedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.Credential{}, domain.ErrNotFound
		}
		return domain.Credential{}, fmt.Errorf("identity credential: find: %w", err)
	}
	return credential, nil
}

// Upsert 写入或更新密码凭据。
func (s *CredentialStore) Upsert(ctx context.Context, credential domain.Credential) error {
	_, err := database.Conn(ctx, s.pool).Exec(ctx, `INSERT INTO credentials (id, user_id, type, secret_hash, status, created_at, updated_at, revoked_at)
		VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6, $7, $8)
		ON CONFLICT (user_id, type) DO UPDATE SET
			secret_hash = EXCLUDED.secret_hash,
			status = EXCLUDED.status,
			updated_at = EXCLUDED.updated_at,
			revoked_at = NULL`,
		credential.ID, credential.UserID, credential.Type, credential.SecretHash, credential.Status,
		credential.CreatedAt, credential.UpdatedAt, credential.RevokedAt)
	if err != nil {
		return fmt.Errorf("identity credential: upsert: %w", err)
	}
	return nil
}
