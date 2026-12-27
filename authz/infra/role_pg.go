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
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

var tenantAdminPermissions = []string{
	"iam.member.manage",
	"iam.registration.review",
	"iam.role.manage",
	"iam.grant.manage",
	"iam.audit.read",
	"iam.projection.manage",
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

func (s *RoleStore) ListRoles(ctx context.Context, tenantID string, limit, offset int) ([]domain.Role, int64, error) {
	var total int64
	if err := database.Conn(ctx, s.pool).QueryRow(ctx, `SELECT COUNT(*) FROM roles WHERE tenant_id = $1::uuid`, tenantID).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("authz role: count: %w", err)
	}
	rows, err := database.Conn(ctx, s.pool).Query(ctx, roleSelect+`
		WHERE tenant_id = $1::uuid ORDER BY is_system DESC, code ASC LIMIT $2 OFFSET $3`, tenantID, limit, offset)
	if err != nil {
		return nil, 0, fmt.Errorf("authz role: list: %w", err)
	}
	defer rows.Close()
	var result []domain.Role
	for rows.Next() {
		role, err := scanRole(rows)
		if err != nil {
			return nil, 0, err
		}
		permissionIDs, err := s.rolePermissionIDs(ctx, role.ID)
		if err != nil {
			return nil, 0, err
		}
		role.PermissionIDs = permissionIDs
		result = append(result, role)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("authz role: rows: %w", err)
	}
	return result, total, nil
}

// FindByID loads a role without requiring the caller to know its tenant.
// Tenant authorization remains an application/interface concern.
func (s *RoleStore) FindByID(ctx context.Context, roleID string) (domain.Role, error) {
	role, err := scanRole(database.Conn(ctx, s.pool).QueryRow(ctx, roleSelect+`
		WHERE id = $1::uuid`, roleID))
	if err != nil {
		return domain.Role{}, err
	}
	permissionIDs, err := s.rolePermissionIDs(ctx, role.ID)
	if err != nil {
		return domain.Role{}, err
	}
	role.PermissionIDs = permissionIDs
	return role, nil
}

func (s *RoleStore) FindRoleByID(ctx context.Context, tenantID, roleID string) (domain.Role, error) {
	role, err := scanRole(database.Conn(ctx, s.pool).QueryRow(ctx, roleSelect+`
		WHERE tenant_id = $1::uuid AND id = $2::uuid`, tenantID, roleID))
	if err != nil {
		return domain.Role{}, err
	}
	permissionIDs, err := s.rolePermissionIDs(ctx, role.ID)
	if err != nil {
		return domain.Role{}, err
	}
	role.PermissionIDs = permissionIDs
	return role, nil
}

func (s *RoleStore) CreateRole(ctx context.Context, role domain.Role, permissionIDs []string, now time.Time) error {
	conn := database.Conn(ctx, s.pool)
	if _, err := conn.Exec(ctx, `INSERT INTO roles (id, tenant_id, code, name, description, is_system, created_at, updated_at)
		VALUES ($1::uuid, $2::uuid, $3, $4, NULLIF($5, ''), FALSE, $6, $6)`,
		role.ID, role.TenantID, role.Code, role.Name, role.Description, now); err != nil {
		if isRolePGError(err, "23505") {
			return domain.ErrConflict
		}
		return fmt.Errorf("authz role: create: %w", err)
	}
	for _, permissionID := range permissionIDs {
		if _, err := conn.Exec(ctx, `INSERT INTO role_permissions (role_id, permission_id)
			VALUES ($1::uuid, $2::uuid) ON CONFLICT DO NOTHING`, role.ID, permissionID); err != nil {
			if isRolePGError(err, "23503") {
				return domain.ErrNotFound
			}
			return fmt.Errorf("authz role: create permission link: %w", err)
		}
	}
	return bumpRevision(ctx, s.pool, role.TenantID, now)
}

func (s *RoleStore) UpdateRole(ctx context.Context, role domain.Role, now time.Time) error {
	tag, err := database.Conn(ctx, s.pool).Exec(ctx, `UPDATE roles SET name = $3, description = NULLIF($4, ''), updated_at = $5
		WHERE tenant_id = $1::uuid AND id = $2::uuid AND is_system = FALSE`,
		role.TenantID, role.ID, role.Name, role.Description, now)
	if err != nil {
		return fmt.Errorf("authz role: update: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrNotFound
	}
	return bumpRevision(ctx, s.pool, role.TenantID, now)
}

func (s *RoleStore) DeleteRole(ctx context.Context, tenantID, roleID string, now time.Time) error {
	tag, err := database.Conn(ctx, s.pool).Exec(ctx, `DELETE FROM roles WHERE tenant_id = $1::uuid AND id = $2::uuid AND is_system = FALSE`, tenantID, roleID)
	if err != nil {
		if isRolePGError(err, "23503") {
			return domain.ErrConflict
		}
		return fmt.Errorf("authz role: delete: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrNotFound
	}
	return bumpRevision(ctx, s.pool, tenantID, now)
}

func (s *RoleStore) SetRolePermissions(ctx context.Context, tenantID, roleID string, permissionIDs []string, now time.Time) error {
	conn := database.Conn(ctx, s.pool)
	tag, err := conn.Exec(ctx, `UPDATE roles SET updated_at = $3 WHERE tenant_id = $1::uuid AND id = $2::uuid AND is_system = FALSE`, tenantID, roleID, now)
	if err != nil {
		return fmt.Errorf("authz role: touch permissions: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrNotFound
	}
	if _, err := conn.Exec(ctx, `DELETE FROM role_permissions WHERE role_id = $1::uuid`, roleID); err != nil {
		return fmt.Errorf("authz role: clear permissions: %w", err)
	}
	for _, permissionID := range permissionIDs {
		if _, err := conn.Exec(ctx, `INSERT INTO role_permissions (role_id, permission_id)
			VALUES ($1::uuid, $2::uuid) ON CONFLICT DO NOTHING`, roleID, permissionID); err != nil {
			if isRolePGError(err, "23503") {
				return domain.ErrNotFound
			}
			return fmt.Errorf("authz role: set permission link: %w", err)
		}
	}
	return bumpRevision(ctx, s.pool, tenantID, now)
}

func (s *RoleStore) ListBindings(ctx context.Context, tenantID, subjectID, roleID string, limit, offset int) ([]domain.RoleBinding, int64, error) {
	query := `SELECT COUNT(*) FROM role_bindings WHERE tenant_id = $1::uuid`
	args := []any{tenantID}
	if subjectID != "" {
		args = append(args, subjectID)
		query += fmt.Sprintf(` AND subject_id = $%d::uuid`, len(args))
	}
	if roleID != "" {
		args = append(args, roleID)
		query += fmt.Sprintf(` AND role_id = $%d::uuid`, len(args))
	}
	var total int64
	if err := database.Conn(ctx, s.pool).QueryRow(ctx, query, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("authz role: count bindings: %w", err)
	}
	listQuery := `SELECT id::text, tenant_id::text, subject_type, subject_id::text, role_id::text,
		COALESCE(granted_by_user_id::text, ''), created_at FROM role_bindings WHERE tenant_id = $1::uuid`
	listArgs := []any{tenantID}
	if subjectID != "" {
		listArgs = append(listArgs, subjectID)
		listQuery += fmt.Sprintf(` AND subject_id = $%d::uuid`, len(listArgs))
	}
	if roleID != "" {
		listArgs = append(listArgs, roleID)
		listQuery += fmt.Sprintf(` AND role_id = $%d::uuid`, len(listArgs))
	}
	listArgs = append(listArgs, limit, offset)
	listQuery += fmt.Sprintf(` ORDER BY created_at DESC, id DESC LIMIT $%d OFFSET $%d`, len(listArgs)-1, len(listArgs))
	rows, err := database.Conn(ctx, s.pool).Query(ctx, listQuery, listArgs...)
	if err != nil {
		return nil, 0, fmt.Errorf("authz role: list bindings: %w", err)
	}
	defer rows.Close()
	var result []domain.RoleBinding
	for rows.Next() {
		var binding domain.RoleBinding
		if err := rows.Scan(&binding.ID, &binding.TenantID, &binding.SubjectType, &binding.SubjectID,
			&binding.RoleID, &binding.GrantedByUserID, &binding.CreatedAt); err != nil {
			return nil, 0, fmt.Errorf("authz role: scan binding: %w", err)
		}
		result = append(result, binding)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("authz role: binding rows: %w", err)
	}
	return result, total, nil
}

func (s *RoleStore) CreateBinding(ctx context.Context, binding domain.RoleBinding) error {
	tag, err := database.Conn(ctx, s.pool).Exec(ctx, `INSERT INTO role_bindings (
		id, tenant_id, subject_type, subject_id, role_id, granted_by_user_id, created_at
	) VALUES ($1::uuid, $2::uuid, $3, $4::uuid, $5::uuid, NULLIF($6, '')::uuid, $7)
		ON CONFLICT (tenant_id, subject_type, subject_id, role_id) DO NOTHING`,
		binding.ID, binding.TenantID, binding.SubjectType, binding.SubjectID, binding.RoleID, binding.GrantedByUserID, binding.CreatedAt)
	if err != nil {
		if isRolePGError(err, "23503") {
			return domain.ErrNotFound
		}
		return fmt.Errorf("authz role: create binding: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrConflict
	}
	return bumpRevision(ctx, s.pool, binding.TenantID, binding.CreatedAt)
}

// FindBindingByID loads one role binding for the read-side DAO.
func (s *RoleStore) FindBindingByID(ctx context.Context, bindingID string) (domain.RoleBinding, error) {
	var binding domain.RoleBinding
	err := database.Conn(ctx, s.pool).QueryRow(ctx, `SELECT id::text, tenant_id::text, subject_type, subject_id::text, role_id::text,
		COALESCE(granted_by_user_id::text, ''), created_at FROM role_bindings WHERE id = $1::uuid`, bindingID).Scan(
		&binding.ID, &binding.TenantID, &binding.SubjectType, &binding.SubjectID, &binding.RoleID,
		&binding.GrantedByUserID, &binding.CreatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.RoleBinding{}, domain.ErrNotFound
		}
		return domain.RoleBinding{}, fmt.Errorf("authz role: find binding: %w", err)
	}
	return binding, nil
}

func (s *RoleStore) DeleteBinding(ctx context.Context, tenantID, bindingID string, now time.Time) error {
	tag, err := database.Conn(ctx, s.pool).Exec(ctx, `DELETE FROM role_bindings WHERE tenant_id = $1::uuid AND id = $2::uuid`, tenantID, bindingID)
	if err != nil {
		return fmt.Errorf("authz role: delete binding: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrNotFound
	}
	return bumpRevision(ctx, s.pool, tenantID, now)
}

func (s *RoleStore) rolePermissionIDs(ctx context.Context, roleID string) ([]string, error) {
	rows, err := database.Conn(ctx, s.pool).Query(ctx, `SELECT permission_id::text FROM role_permissions WHERE role_id = $1::uuid ORDER BY permission_id`, roleID)
	if err != nil {
		return nil, fmt.Errorf("authz role: list permissions: %w", err)
	}
	defer rows.Close()
	var result []string
	for rows.Next() {
		var permissionID string
		if err := rows.Scan(&permissionID); err != nil {
			return nil, fmt.Errorf("authz role: scan permission id: %w", err)
		}
		result = append(result, permissionID)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("authz role: permission rows: %w", err)
	}
	return result, nil
}

const roleSelect = `SELECT id::text, tenant_id::text, code, name, COALESCE(description, ''), is_system, created_at, updated_at
	FROM roles`

func scanRole(row interface{ Scan(...any) error }) (domain.Role, error) {
	var role domain.Role
	if err := row.Scan(&role.ID, &role.TenantID, &role.Code, &role.Name, &role.Description,
		&role.IsSystem, &role.CreatedAt, &role.UpdatedAt); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.Role{}, domain.ErrNotFound
		}
		return domain.Role{}, fmt.Errorf("authz role: scan: %w", err)
	}
	return role, nil
}

func isRolePGError(err error, code string) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == code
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
