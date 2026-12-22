// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: 租户 PostgreSQL 仓储
// +----------------------------------------------------------------------
package infra

import (
	"context"
	"errors"
	"fmt"

	"github.com/darkerjoe/lioniam/platform/database"
	"github.com/darkerjoe/lioniam/tenancy/domain"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// TenantStore 实现 TenantRepository。
type TenantStore struct {
	pool *pgxpool.Pool
}

// NewTenantStore 创建租户仓储。
func NewTenantStore(pool *pgxpool.Pool) *TenantStore {
	return &TenantStore{pool: pool}
}

// Create 创建租户。
func (s *TenantStore) Create(ctx context.Context, tenant domain.Tenant) error {
	_, err := database.Conn(ctx, s.pool).Exec(ctx, `INSERT INTO tenants (id, name, slug, status, settings, created_at, updated_at, deleted_at)
		VALUES ($1::uuid, $2, $3, $4, $5::jsonb, $6, $7, $8)`,
		tenant.ID, tenant.Name, tenant.Slug, tenant.Status, string(tenant.Settings), tenant.CreatedAt, tenant.UpdatedAt, tenant.DeletedAt)
	if err != nil {
		return fmt.Errorf("tenancy tenant: create: %w", err)
	}
	return nil
}

func (s *TenantStore) Update(ctx context.Context, tenant domain.Tenant) error {
	tag, err := database.Conn(ctx, s.pool).Exec(ctx, `UPDATE tenants SET name = $2, status = $3, settings = $4::jsonb,
		updated_at = $5, deleted_at = $6 WHERE id = $1::uuid`,
		tenant.ID, tenant.Name, tenant.Status, string(tenant.Settings), tenant.UpdatedAt, tenant.DeletedAt)
	if err != nil {
		return fmt.Errorf("tenancy tenant: update: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func (s *TenantStore) List(ctx context.Context, status string, limit, offset int) ([]domain.Tenant, int64, error) {
	where := `WHERE ($1 = '' OR status = $1)`
	var total int64
	if err := database.Conn(ctx, s.pool).QueryRow(ctx, `SELECT COUNT(*) FROM tenants `+where, status).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("tenancy tenant: count: %w", err)
	}
	rows, err := database.Conn(ctx, s.pool).Query(ctx, `SELECT id::text, name, slug, status, settings, created_at, updated_at, deleted_at
		FROM tenants `+where+` ORDER BY created_at DESC, id DESC LIMIT $2 OFFSET $3`, status, limit, offset)
	if err != nil {
		return nil, 0, fmt.Errorf("tenancy tenant: list: %w", err)
	}
	defer rows.Close()
	var result []domain.Tenant
	for rows.Next() {
		var tenant domain.Tenant
		var settings []byte
		if err := rows.Scan(&tenant.ID, &tenant.Name, &tenant.Slug, &tenant.Status, &settings,
			&tenant.CreatedAt, &tenant.UpdatedAt, &tenant.DeletedAt); err != nil {
			return nil, 0, fmt.Errorf("tenancy tenant: scan: %w", err)
		}
		tenant.Settings = settings
		result = append(result, tenant)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("tenancy tenant: rows: %w", err)
	}
	return result, total, nil
}

// FindByID 按 ID 查询租户。
func (s *TenantStore) FindByID(ctx context.Context, id string) (domain.Tenant, error) {
	var tenant domain.Tenant
	var settings []byte
	err := database.Conn(ctx, s.pool).QueryRow(ctx, `SELECT id::text, name, slug, status, settings, created_at, updated_at, deleted_at
		FROM tenants WHERE id = $1::uuid`, id).Scan(
		&tenant.ID, &tenant.Name, &tenant.Slug, &tenant.Status, &settings, &tenant.CreatedAt, &tenant.UpdatedAt, &tenant.DeletedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.Tenant{}, domain.ErrNotFound
		}
		return domain.Tenant{}, fmt.Errorf("tenancy tenant: find: %w", err)
	}
	tenant.Settings = settings
	return tenant, nil
}

// FindBySlug 按 slug 查询租户。
func (s *TenantStore) FindBySlug(ctx context.Context, slug string) (domain.Tenant, error) {
	var tenant domain.Tenant
	var settings []byte
	err := database.Conn(ctx, s.pool).QueryRow(ctx, `SELECT id::text, name, slug, status, settings, created_at, updated_at, deleted_at
		FROM tenants WHERE slug = $1`, slug).Scan(
		&tenant.ID, &tenant.Name, &tenant.Slug, &tenant.Status, &settings, &tenant.CreatedAt, &tenant.UpdatedAt, &tenant.DeletedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.Tenant{}, domain.ErrNotFound
		}
		return domain.Tenant{}, fmt.Errorf("tenancy tenant: find by slug: %w", err)
	}
	tenant.Settings = settings
	return tenant, nil
}
