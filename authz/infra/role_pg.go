// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: 角色、角色权限与邀请角色绑定 PostgreSQL 仓储（M2）
// +----------------------------------------------------------------------
package infra

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/darkerjoe/lioniam/authz/domain"
	"github.com/darkerjoe/lioniam/platform/database"
	"github.com/darkerjoe/lioniam/platform/ids"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var tenantAdminPermissions = []string{
	"iam.member.manage",
	"iam.registration.review",
	"iam.role.manage",
	"iam.grant.manage",
	"iam.audit.read",
}

// RoleStore 提供租户角色、权限种子与邀请绑定能力。
type RoleStore struct {
	pool *pgxpool.Pool
}

// NewRoleStore 创建角色仓储。
func NewRoleStore(pool *pgxpool.Pool) *RoleStore {
	return &RoleStore{pool: pool}
}

// ProvisionTenantAdmin 创建/确保租户管理员系统角色并绑定租户级权限。
func (s *RoleStore) ProvisionTenantAdmin(ctx context.Context, tenantID, roleID string, now time.Time) error {
	conn := database.Conn(ctx, s.pool)
	var actualID string
	err := conn.QueryRow(ctx, `INSERT INTO roles (id, tenant_id, code, name, description, is_system, created_at, updated_at)
		VALUES ($1::uuid, $2::uuid, 'tenant_admin', '租户管理员', '租户级 IAM 管理员', TRUE, $3, $3)
		ON CONFLICT (tenant_id, code) DO UPDATE SET
			name = EXCLUDED.name, description = EXCLUDED.description, is_system = TRUE, updated_at = EXCLUDED.updated_at
		RETURNING id::text`, roleID, tenantID, now).Scan(&actualID)
	if err != nil {
		return fmt.Errorf("authz role: provision tenant admin: %w", err)
	}
	if _, err := conn.Exec(ctx, `INSERT INTO role_permissions (role_id, permission_id)
		SELECT $1::uuid, p.id FROM permissions p WHERE p.permission_key = ANY($2::text[])
		ON CONFLICT DO NOTHING`, actualID, tenantAdminPermissions); err != nil {
		return fmt.Errorf("authz role: provision tenant admin permissions: %w", err)
	}
	if _, err := conn.Exec(ctx, `INSERT INTO authz_revisions (tenant_id, revision, updated_at)
		VALUES ($1::uuid, 1, $2) ON CONFLICT (tenant_id) DO NOTHING`, tenantID, now); err != nil {
		return fmt.Errorf("authz role: initialize revision: %w", err)
	}
	return nil
}

// ProvisionTenantMember 创建/确保租户默认成员系统角色（无 IAM 管理权限）。
func (s *RoleStore) ProvisionTenantMember(ctx context.Context, tenantID, roleID string, now time.Time) error {
	_, err := database.Conn(ctx, s.pool).Exec(ctx, `INSERT INTO roles (id, tenant_id, code, name, description, is_system, created_at, updated_at)
		VALUES ($1::uuid, $2::uuid, 'member', '成员', '租户默认成员角色', TRUE, $3, $3)
		ON CONFLICT (tenant_id, code) DO UPDATE SET
			name = EXCLUDED.name, description = EXCLUDED.description, is_system = TRUE, updated_at = EXCLUDED.updated_at`,
		roleID, tenantID, now)
	if err != nil {
		return fmt.Errorf("authz role: provision tenant member: %w", err)
	}
	return nil
}

// AssignRoleByCode 将指定 code 的租户角色绑定给用户。
func (s *RoleStore) AssignRoleByCode(ctx context.Context, tenantID, userID, code, grantedBy string, now time.Time) error {
	role, err := s.FindByTenantCode(ctx, tenantID, code)
	if err != nil {
		return err
	}
	bindingID, err := ids.New()
	if err != nil {
		return err
	}
	tag, err := database.Conn(ctx, s.pool).Exec(ctx, `INSERT INTO role_bindings (
		id, tenant_id, subject_type, subject_id, role_id, granted_by_user_id, created_at
	) VALUES ($1::uuid, $2::uuid, 'user', $3::uuid, $4::uuid, NULLIF($5, '')::uuid, $6)
	ON CONFLICT (tenant_id, subject_type, subject_id, role_id) DO NOTHING`,
		bindingID, tenantID, userID, role.ID, grantedBy, now)
	if err != nil {
		return fmt.Errorf("authz role: assign by code: %w", err)
	}
	if tag.RowsAffected() > 0 {
		return bumpRevision(ctx, s.pool, tenantID, now)
	}
	return nil
}

// FindByTenantCode 按租户与 code 查询角色。
func (s *RoleStore) FindByTenantCode(ctx context.Context, tenantID, code string) (domain.Role, error) {
	var role domain.Role
	err := database.Conn(ctx, s.pool).QueryRow(ctx, `SELECT id::text, tenant_id::text, code, name, COALESCE(description, ''), is_system, created_at, updated_at
		FROM roles WHERE tenant_id = $1::uuid AND code = $2`, tenantID, code).Scan(
		&role.ID, &role.TenantID, &role.Code, &role.Name, &role.Description, &role.IsSystem, &role.CreatedAt, &role.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.Role{}, domain.ErrNotFound
		}
		return domain.Role{}, fmt.Errorf("authz role: find by code: %w", err)
	}
	return role, nil
}

// ValidateTenantRoles 校验角色均属于目标租户。
func (s *RoleStore) ValidateTenantRoles(ctx context.Context, tenantID string, roleIDs []string) error {
	for _, roleID := range roleIDs {
		var exists bool
		if err := database.Conn(ctx, s.pool).QueryRow(ctx, `SELECT EXISTS (
			SELECT 1 FROM roles WHERE tenant_id = $1::uuid AND id = $2::uuid
		)`, tenantID, roleID).Scan(&exists); err != nil {
			return fmt.Errorf("authz role: validate: %w", err)
		}
		if !exists {
			return fmt.Errorf("role %s does not belong to tenant", roleID)
		}
	}
	return nil
}

// BindInvitationRoles 将邀请目标角色批量转换为用户角色绑定。
func (s *RoleStore) BindInvitationRoles(ctx context.Context, invitationID, tenantID, userID, grantedBy string, now time.Time) error {
	conn := database.Conn(ctx, s.pool)
	rows, err := conn.Query(ctx, `SELECT role_id::text FROM invitation_roles WHERE invitation_id = $1::uuid`, invitationID)
	if err != nil {
		return fmt.Errorf("authz role: list invitation roles: %w", err)
	}
	var roleIDs []string
	for rows.Next() {
		var roleID string
		if err := rows.Scan(&roleID); err != nil {
			rows.Close()
			return fmt.Errorf("authz role: scan invitation role: %w", err)
		}
		roleIDs = append(roleIDs, roleID)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return fmt.Errorf("authz role: invitation roles: %w", err)
	}
	inserted := false
	for _, roleID := range roleIDs {
		bindingID, err := ids.New()
		if err != nil {
			return err
		}
		tag, err := conn.Exec(ctx, `INSERT INTO role_bindings (
			id, tenant_id, subject_type, subject_id, role_id, granted_by_user_id, created_at
		) VALUES ($1::uuid, $2::uuid, 'user', $3::uuid, $4::uuid, NULLIF($5, '')::uuid, $6)
		ON CONFLICT (tenant_id, subject_type, subject_id, role_id) DO NOTHING`,
			bindingID, tenantID, userID, roleID, grantedBy, now)
		if err != nil {
			return fmt.Errorf("authz role: bind invitation role: %w", err)
		}
		if tag.RowsAffected() > 0 {
			inserted = true
		}
	}
	if inserted {
		return bumpRevision(ctx, s.pool, tenantID, now)
	}
	return nil
}

func bumpRevision(ctx context.Context, pool *pgxpool.Pool, tenantID string, now time.Time) error {
	_, err := database.Conn(ctx, pool).Exec(ctx, `INSERT INTO authz_revisions (tenant_id, revision, updated_at)
		VALUES ($1::uuid, 2, $2)
		ON CONFLICT (tenant_id) DO UPDATE SET revision = authz_revisions.revision + 1, updated_at = EXCLUDED.updated_at`,
		tenantID, now)
	if err != nil {
		return fmt.Errorf("authz role: bump revision: %w", err)
	}
	return nil
}
