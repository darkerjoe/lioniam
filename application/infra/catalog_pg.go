// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: 资源类型与权限目录 PostgreSQL 仓储（M3）
// +----------------------------------------------------------------------
package infra

import (
	"context"
	"errors"
	"fmt"

	"github.com/darkerjoe/lioniam/application/domain"
	"github.com/darkerjoe/lioniam/platform/database"
	platformdomain "github.com/darkerjoe/lioniam/platform/domain"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type CatalogStore struct {
	pool *pgxpool.Pool
}

func NewCatalogStore(pool *pgxpool.Pool) *CatalogStore {
	return &CatalogStore{pool: pool}
}

func (s *CatalogStore) CreateResourceType(ctx context.Context, resourceType domain.ResourceType) error {
	_, err := database.Conn(ctx, s.pool).Exec(ctx, `INSERT INTO resource_types (
		id, app_id, key, description, created_at
	) VALUES ($1::uuid, $2::uuid, $3, NULLIF($4, ''), $5)`,
		resourceType.ID, resourceType.AppID, resourceType.Key, resourceType.Description, resourceType.CreatedAt)
	if err != nil {
		if isUniqueViolation(err) {
			return platformdomain.Conflict("resource_type", "key", "application.resource_type_exists", "resource type already exists", domain.ErrAlreadyExists)
		}
		return fmt.Errorf("application catalog: create resource type: %w", err)
	}
	return nil
}

func (s *CatalogStore) FindResourceType(ctx context.Context, appID, key string) (domain.ResourceType, error) {
	var resourceType domain.ResourceType
	err := database.Conn(ctx, s.pool).QueryRow(ctx, `SELECT id::text, app_id::text, key,
		COALESCE(description, ''), created_at FROM resource_types WHERE app_id = $1::uuid AND key = $2`,
		appID, key).Scan(&resourceType.ID, &resourceType.AppID, &resourceType.Key, &resourceType.Description, &resourceType.CreatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.ResourceType{}, domain.ErrNotFound
		}
		return domain.ResourceType{}, fmt.Errorf("application catalog: find resource type: %w", err)
	}
	return resourceType, nil
}

func (s *CatalogStore) ListResourceTypes(ctx context.Context, appID string) ([]domain.ResourceType, error) {
	rows, err := database.Conn(ctx, s.pool).Query(ctx, `SELECT id::text, app_id::text, key,
		COALESCE(description, ''), created_at FROM resource_types WHERE app_id = $1::uuid ORDER BY key`, appID)
	if err != nil {
		return nil, fmt.Errorf("application catalog: list resource types: %w", err)
	}
	defer rows.Close()
	var result []domain.ResourceType
	for rows.Next() {
		var item domain.ResourceType
		if err := rows.Scan(&item.ID, &item.AppID, &item.Key, &item.Description, &item.CreatedAt); err != nil {
			return nil, fmt.Errorf("application catalog: scan resource type: %w", err)
		}
		result = append(result, item)
	}
	return result, rows.Err()
}

func (s *CatalogStore) CreatePermission(ctx context.Context, permission domain.Permission) error {
	_, err := database.Conn(ctx, s.pool).Exec(ctx, `INSERT INTO permissions (
		id, app_id, permission_key, resource_type, action, description, created_at
	) VALUES ($1::uuid, $2::uuid, $3, $4, $5, NULLIF($6, ''), $7)`,
		permission.ID, permission.AppID, permission.PermissionKey, permission.ResourceType,
		permission.Action, permission.Description, permission.CreatedAt)
	if err != nil {
		if isUniqueViolation(err) {
			return platformdomain.Conflict("permission", "permission_key", "application.permission_exists", "permission already exists", domain.ErrAlreadyExists)
		}
		return fmt.Errorf("application catalog: create permission: %w", err)
	}
	return nil
}

func (s *CatalogStore) FindPermission(ctx context.Context, permissionKey string) (domain.Permission, error) {
	var permission domain.Permission
	err := database.Conn(ctx, s.pool).QueryRow(ctx, `SELECT id::text, app_id::text, permission_key,
		resource_type, action, COALESCE(description, ''), created_at FROM permissions WHERE permission_key = $1`,
		permissionKey).Scan(&permission.ID, &permission.AppID, &permission.PermissionKey,
		&permission.ResourceType, &permission.Action, &permission.Description, &permission.CreatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.Permission{}, domain.ErrNotFound
		}
		return domain.Permission{}, fmt.Errorf("application catalog: find permission: %w", err)
	}
	return permission, nil
}

func (s *CatalogStore) FindPermissionsByIDs(ctx context.Context, ids []string) ([]domain.Permission, error) {
	if len(ids) == 0 {
		return []domain.Permission{}, nil
	}
	rows, err := database.Conn(ctx, s.pool).Query(ctx, `SELECT id::text, app_id::text, permission_key,
		resource_type, action, COALESCE(description, ''), created_at FROM permissions
		WHERE id = ANY($1::uuid[]) ORDER BY permission_key`, ids)
	if err != nil {
		return nil, fmt.Errorf("application catalog: find permissions by ids: %w", err)
	}
	defer rows.Close()
	var result []domain.Permission
	for rows.Next() {
		var item domain.Permission
		if err := rows.Scan(&item.ID, &item.AppID, &item.PermissionKey, &item.ResourceType,
			&item.Action, &item.Description, &item.CreatedAt); err != nil {
			return nil, fmt.Errorf("application catalog: scan permission: %w", err)
		}
		result = append(result, item)
	}
	return result, rows.Err()
}

func (s *CatalogStore) ListAllPermissions(ctx context.Context) ([]domain.Permission, error) {
	rows, err := database.Conn(ctx, s.pool).Query(ctx, `SELECT id::text, app_id::text, permission_key,
		resource_type, action, COALESCE(description, ''), created_at FROM permissions
		ORDER BY permission_key`)
	if err != nil {
		return nil, fmt.Errorf("application catalog: list all permissions: %w", err)
	}
	defer rows.Close()
	var result []domain.Permission
	for rows.Next() {
		var item domain.Permission
		if err := rows.Scan(&item.ID, &item.AppID, &item.PermissionKey, &item.ResourceType,
			&item.Action, &item.Description, &item.CreatedAt); err != nil {
			return nil, fmt.Errorf("application catalog: scan permission: %w", err)
		}
		result = append(result, item)
	}
	return result, rows.Err()
}

func (s *CatalogStore) ListPermissions(ctx context.Context, appID string) ([]domain.Permission, error) {
	rows, err := database.Conn(ctx, s.pool).Query(ctx, `SELECT id::text, app_id::text, permission_key,
		resource_type, action, COALESCE(description, ''), created_at FROM permissions
		WHERE app_id = $1::uuid ORDER BY permission_key`, appID)
	if err != nil {
		return nil, fmt.Errorf("application catalog: list permissions: %w", err)
	}
	defer rows.Close()
	var result []domain.Permission
	for rows.Next() {
		var item domain.Permission
		if err := rows.Scan(&item.ID, &item.AppID, &item.PermissionKey, &item.ResourceType,
			&item.Action, &item.Description, &item.CreatedAt); err != nil {
			return nil, fmt.Errorf("application catalog: scan permission: %w", err)
		}
		result = append(result, item)
	}
	return result, rows.Err()
}
