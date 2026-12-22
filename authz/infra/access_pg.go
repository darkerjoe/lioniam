// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: 授权判定、资源 ACL 与策略版本 PostgreSQL 仓储（M4）
// +----------------------------------------------------------------------
package infra

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/darkerjoe/lioniam/authz/domain"
	"github.com/darkerjoe/lioniam/platform/database"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type AccessStore struct {
	pool *pgxpool.Pool
}

func NewAccessStore(pool *pgxpool.Pool) *AccessStore {
	return &AccessStore{pool: pool}
}

func (s *AccessStore) ListActiveTenants(ctx context.Context, userID string) ([]string, string, error) {
	rows, err := database.Conn(ctx, s.pool).Query(ctx, `SELECT m.tenant_id::text, m.is_home
		FROM memberships m JOIN tenants t ON t.id = m.tenant_id
		WHERE m.user_id = $1::uuid AND m.status = 'active' AND t.status = 'active'
		ORDER BY m.is_home DESC, m.created_at ASC`, userID)
	if err != nil {
		return nil, "", fmt.Errorf("authz access: list tenants: %w", err)
	}
	defer rows.Close()
	var tenantIDs []string
	homeTenantID := ""
	for rows.Next() {
		var tenantID string
		var isHome bool
		if err := rows.Scan(&tenantID, &isHome); err != nil {
			return nil, "", fmt.Errorf("authz access: scan tenant: %w", err)
		}
		tenantIDs = append(tenantIDs, tenantID)
		if isHome {
			homeTenantID = tenantID
		}
	}
	if err := rows.Err(); err != nil {
		return nil, "", fmt.Errorf("authz access: tenant rows: %w", err)
	}
	return tenantIDs, homeTenantID, nil
}

func (s *AccessStore) TenantActive(ctx context.Context, tenantID string) (bool, error) {
	var exists bool
	if err := database.Conn(ctx, s.pool).QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM tenants WHERE id = $1::uuid AND status = 'active'
	)`, tenantID).Scan(&exists); err != nil {
		return false, fmt.Errorf("authz access: tenant active: %w", err)
	}
	return exists, nil
}

func (s *AccessStore) HasRolePermission(ctx context.Context, tenantID, userID, permissionKey string) (bool, error) {
	var exists bool
	if err := database.Conn(ctx, s.pool).QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM role_bindings rb
		JOIN role_permissions rp ON rp.role_id = rb.role_id
		JOIN permissions p ON p.id = rp.permission_id
		WHERE rb.tenant_id = $1::uuid AND rb.subject_type = 'user' AND rb.subject_id = $2::uuid
			AND p.permission_key = $3
	)`, tenantID, userID, permissionKey).Scan(&exists); err != nil {
		return false, fmt.Errorf("authz access: role permission: %w", err)
	}
	return exists, nil
}

func (s *AccessStore) HasResourceGrant(ctx context.Context, tenantID, resourceType, resourceID, userID, permissionKey string, now time.Time) (bool, error) {
	var exists bool
	if err := database.Conn(ctx, s.pool).QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM resource_grants
		WHERE tenant_id = $1::uuid AND resource_type = $2 AND resource_id = $3
			AND subject_type = 'user' AND subject_id = $4::uuid AND permission_key = $5
			AND (expires_at IS NULL OR expires_at > $6)
	)`, tenantID, resourceType, resourceID, userID, permissionKey, now).Scan(&exists); err != nil {
		return false, fmt.Errorf("authz access: resource grant: %w", err)
	}
	return exists, nil
}

func (s *AccessStore) GetRevision(ctx context.Context, tenantID string) (string, error) {
	var revision int64
	if err := database.Conn(ctx, s.pool).QueryRow(ctx, `SELECT COALESCE((
		SELECT revision FROM authz_revisions WHERE tenant_id = $1::uuid
	), 1)`, tenantID).Scan(&revision); err != nil {
		return "", fmt.Errorf("authz access: get revision: %w", err)
	}
	return strconv.FormatInt(revision, 10), nil
}

func (s *AccessStore) IncrementRevision(ctx context.Context, tenantID string, now time.Time) error {
	_, err := database.Conn(ctx, s.pool).Exec(ctx, `INSERT INTO authz_revisions (tenant_id, revision, updated_at)
		VALUES ($1::uuid, 2, $2)
		ON CONFLICT (tenant_id) DO UPDATE SET revision = authz_revisions.revision + 1, updated_at = EXCLUDED.updated_at`,
		tenantID, now)
	if err != nil {
		return fmt.Errorf("authz access: increment revision: %w", err)
	}
	return nil
}

func (s *AccessStore) CreateGrant(ctx context.Context, grant domain.ResourceGrant) error {
	tag, err := database.Conn(ctx, s.pool).Exec(ctx, `INSERT INTO resource_grants (
		id, tenant_id, resource_type, resource_id, subject_type, subject_id,
		permission_key, granted_by_user_id, expires_at, created_at
	) VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6::uuid, $7, NULLIF($8, '')::uuid, $9, $10)
		ON CONFLICT (tenant_id, resource_type, resource_id, subject_type, subject_id, permission_key) DO NOTHING`,
		grant.ID, grant.TenantID, grant.ResourceType, grant.ResourceID, grant.SubjectType, grant.SubjectID,
		grant.PermissionKey, grant.GrantedByUserID, grant.ExpiresAt, grant.CreatedAt)
	if err != nil {
		return fmt.Errorf("authz access: create grant: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrGrantConflict
	}
	return nil
}

func (s *AccessStore) FindGrantByID(ctx context.Context, grantID string) (domain.ResourceGrant, error) {
	return scanGrant(database.Conn(ctx, s.pool).QueryRow(ctx, grantSelect+` WHERE id = $1::uuid`, grantID))
}

func (s *AccessStore) DeleteGrant(ctx context.Context, grantID string) error {
	tag, err := database.Conn(ctx, s.pool).Exec(ctx, `DELETE FROM resource_grants WHERE id = $1::uuid`, grantID)
	if err != nil {
		return fmt.Errorf("authz access: delete grant: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrGrantNotFound
	}
	return nil
}

func (s *AccessStore) ListGrants(ctx context.Context, filter domain.GrantFilter) ([]domain.ResourceGrant, error) {
	query := grantSelectRows + ` JOIN permissions p ON p.permission_key = rg.permission_key WHERE 1 = 1`
	var args []any
	if filter.TenantID != "" {
		args = append(args, filter.TenantID)
		query += fmt.Sprintf(` AND rg.tenant_id = $%d::uuid`, len(args))
	}
	if filter.AppID != "" {
		args = append(args, filter.AppID)
		query += fmt.Sprintf(` AND p.app_id = $%d::uuid`, len(args))
	}
	if filter.ResourceType != "" {
		args = append(args, filter.ResourceType)
		query += fmt.Sprintf(` AND rg.resource_type = $%d`, len(args))
	}
	if filter.ResourceID != "" {
		args = append(args, filter.ResourceID)
		query += fmt.Sprintf(` AND rg.resource_id = $%d`, len(args))
	}
	query += ` ORDER BY rg.created_at DESC, rg.id DESC`
	rows, err := database.Conn(ctx, s.pool).Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("authz access: list grants: %w", err)
	}
	defer rows.Close()
	var result []domain.ResourceGrant
	for rows.Next() {
		grant, err := scanGrant(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, grant)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("authz access: grant rows: %w", err)
	}
	return result, nil
}

const grantSelect = `SELECT id::text, tenant_id::text, resource_type, resource_id, subject_type, subject_id::text,
	permission_key, COALESCE(granted_by_user_id::text, ''), expires_at, created_at FROM resource_grants`

const grantSelectRows = `SELECT rg.id::text, rg.tenant_id::text, rg.resource_type, rg.resource_id, rg.subject_type,
	rg.subject_id::text, rg.permission_key, COALESCE(rg.granted_by_user_id::text, ''), rg.expires_at, rg.created_at
	FROM resource_grants rg`

func scanGrant(row interface{ Scan(...any) error }) (domain.ResourceGrant, error) {
	var grant domain.ResourceGrant
	if err := row.Scan(&grant.ID, &grant.TenantID, &grant.ResourceType, &grant.ResourceID,
		&grant.SubjectType, &grant.SubjectID, &grant.PermissionKey, &grant.GrantedByUserID,
		&grant.ExpiresAt, &grant.CreatedAt); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.ResourceGrant{}, domain.ErrGrantNotFound
		}
		return domain.ResourceGrant{}, fmt.Errorf("authz access: scan grant: %w", err)
	}
	return grant, nil
}
