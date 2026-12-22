// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: 令牌签名密钥元数据仓储与多密钥提供者（M3）
// +----------------------------------------------------------------------
package infra

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/darkerjoe/lioniam/oauth/domain"
	"github.com/darkerjoe/lioniam/platform/crypto"
	"github.com/darkerjoe/lioniam/platform/database"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

type SigningKeyStore struct {
	pool *pgxpool.Pool
}

func NewSigningKeyStore(pool *pgxpool.Pool) *SigningKeyStore {
	return &SigningKeyStore{pool: pool}
}

func (s *SigningKeyStore) Create(ctx context.Context, key domain.SigningKey) error {
	_, err := database.Conn(ctx, s.pool).Exec(ctx, `INSERT INTO signing_keys (
		id, kid, alg, key_ref, public_jwk, status, created_at, activated_at, retired_at
	) VALUES ($1::uuid, $2, $3, $4, $5::jsonb, $6, $7, $8, $9)`,
		key.ID, key.KID, key.Alg, key.KeyRef, string(key.PublicJWK), key.Status,
		key.CreatedAt, key.ActivatedAt, key.RetiredAt)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return domain.ErrSigningKeyExists
		}
		return fmt.Errorf("oauth signing key: create: %w", err)
	}
	return nil
}

func (s *SigningKeyStore) FindByKID(ctx context.Context, kid string) (domain.SigningKey, error) {
	return scanSigningKey(database.Conn(ctx, s.pool).QueryRow(ctx, signingKeySelect+` WHERE kid = $1`, kid))
}

func (s *SigningKeyStore) List(ctx context.Context) ([]domain.SigningKey, error) {
	return s.query(ctx, signingKeySelect+` ORDER BY created_at ASC, kid ASC`)
}

func (s *SigningKeyStore) Active(ctx context.Context) ([]domain.SigningKey, error) {
	return s.query(ctx, signingKeySelect+` WHERE status = 'active' ORDER BY activated_at DESC NULLS LAST, created_at DESC, kid ASC`)
}

func (s *SigningKeyStore) Count(ctx context.Context) (int, error) {
	var count int
	if err := database.Conn(ctx, s.pool).QueryRow(ctx, `SELECT COUNT(*) FROM signing_keys`).Scan(&count); err != nil {
		return 0, fmt.Errorf("oauth signing key: count: %w", err)
	}
	return count, nil
}

func (s *SigningKeyStore) Activate(ctx context.Context, kid string, now time.Time) error {
	tag, err := database.Conn(ctx, s.pool).Exec(ctx, `UPDATE signing_keys SET status = 'active', activated_at = $2
		WHERE kid = $1 AND status IN ('next', 'active')`, kid, now)
	if err != nil {
		return fmt.Errorf("oauth signing key: activate: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrSigningKeyNotFound
	}
	return nil
}

func (s *SigningKeyStore) Retire(ctx context.Context, kid string, now time.Time) error {
	tag, err := database.Conn(ctx, s.pool).Exec(ctx, `UPDATE signing_keys SET status = 'retired', retired_at = $2
		WHERE kid = $1 AND status = 'active'`, kid, now)
	if err != nil {
		return fmt.Errorf("oauth signing key: retire: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrSigningKeyNotFound
	}
	return nil
}

func (s *SigningKeyStore) query(ctx context.Context, query string, args ...any) ([]domain.SigningKey, error) {
	rows, err := database.Conn(ctx, s.pool).Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("oauth signing key: list: %w", err)
	}
	defer rows.Close()
	var result []domain.SigningKey
	for rows.Next() {
		key, err := scanSigningKey(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, key)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("oauth signing key: rows: %w", err)
	}
	return result, nil
}

const signingKeySelect = `SELECT id::text, kid, alg, key_ref, public_jwk, status, created_at, activated_at, retired_at
	FROM signing_keys`

func scanSigningKey(row interface{ Scan(...any) error }) (domain.SigningKey, error) {
	var key domain.SigningKey
	err := row.Scan(&key.ID, &key.KID, &key.Alg, &key.KeyRef, &key.PublicJWK, &key.Status,
		&key.CreatedAt, &key.ActivatedAt, &key.RetiredAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.SigningKey{}, domain.ErrSigningKeyNotFound
		}
		return domain.SigningKey{}, fmt.Errorf("oauth signing key: scan: %w", err)
	}
	return key, nil
}

// SigningKeyProvider 从 signing_keys 元数据加载活动密钥；无元数据时回退到文件密钥。
type SigningKeyProvider struct {
	store    *SigningKeyStore
	fallback crypto.KeyProvider
	mu       sync.Mutex
	cache    map[string]crypto.SigningKey
}

func NewSigningKeyProvider(store *SigningKeyStore, fallback crypto.KeyProvider) *SigningKeyProvider {
	return &SigningKeyProvider{store: store, fallback: fallback, cache: map[string]crypto.SigningKey{}}
}

func (p *SigningKeyProvider) Current(ctx context.Context) (crypto.SigningKey, error) {
	active, err := p.store.Active(ctx)
	if err != nil {
		return crypto.SigningKey{}, err
	}
	if len(active) > 0 {
		return p.load(ctx, active[0])
	}
	useFallback, err := p.useFallback(ctx)
	if err != nil {
		return crypto.SigningKey{}, err
	}
	if useFallback {
		return p.fallback.Current(ctx)
	}
	return crypto.SigningKey{}, domain.ErrSigningKeyUnavailable
}

func (p *SigningKeyProvider) Keys(ctx context.Context) ([]crypto.SigningKey, error) {
	active, err := p.store.Active(ctx)
	if err != nil {
		return nil, err
	}
	if len(active) == 0 {
		useFallback, err := p.useFallback(ctx)
		if err != nil {
			return nil, err
		}
		if useFallback {
			return p.fallback.Keys(ctx)
		}
		return []crypto.SigningKey{}, nil
	}
	result := make([]crypto.SigningKey, 0, len(active))
	for _, meta := range active {
		key, err := p.load(ctx, meta)
		if err != nil {
			return nil, err
		}
		result = append(result, key)
	}
	return result, nil
}

func (p *SigningKeyProvider) Find(ctx context.Context, kid string) (crypto.SigningKey, error) {
	if kid == "" {
		return crypto.SigningKey{}, fmt.Errorf("crypto: signing key id is required")
	}
	meta, err := p.store.FindByKID(ctx, kid)
	if err == nil {
		if meta.Status != domain.SigningKeyActive {
			return crypto.SigningKey{}, domain.ErrSigningKeyUnavailable
		}
		return p.load(ctx, meta)
	}
	if !errors.Is(err, domain.ErrSigningKeyNotFound) {
		return crypto.SigningKey{}, err
	}
	useFallback, err := p.useFallback(ctx)
	if err != nil {
		return crypto.SigningKey{}, err
	}
	if useFallback {
		return p.fallback.Find(ctx, kid)
	}
	return crypto.SigningKey{}, domain.ErrSigningKeyNotFound
}

func (p *SigningKeyProvider) useFallback(ctx context.Context) (bool, error) {
	count, err := p.store.Count(ctx)
	if err != nil {
		return false, err
	}
	return count == 0 && p.fallback != nil, nil
}

func (p *SigningKeyProvider) load(ctx context.Context, meta domain.SigningKey) (crypto.SigningKey, error) {
	p.mu.Lock()
	if key, ok := p.cache[meta.KID]; ok {
		p.mu.Unlock()
		return key, nil
	}
	p.mu.Unlock()
	provider := crypto.NewFileKeyProvider(meta.KeyRef, meta.KID, meta.Alg)
	key, err := provider.Current(ctx)
	if err != nil {
		return crypto.SigningKey{}, err
	}
	p.mu.Lock()
	p.cache[meta.KID] = key
	p.mu.Unlock()
	return key, nil
}
