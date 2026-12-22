// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: 租户系统角色与邀请角色绑定用例（M2）
// +----------------------------------------------------------------------
package service

import (
	"context"
	"fmt"
	"time"

	applicationdomain "github.com/darkerjoe/lioniam/application/domain"
	auditdomain "github.com/darkerjoe/lioniam/audit/domain"
	"github.com/darkerjoe/lioniam/authz/domain"
	identitydomain "github.com/darkerjoe/lioniam/identity/domain"
	"github.com/darkerjoe/lioniam/platform/clock"
	"github.com/darkerjoe/lioniam/platform/ids"
)

// RoleStore 是角色仓储端口。
type RoleStore interface {
	ProvisionTenantAdmin(ctx context.Context, tenantID, roleID string, now time.Time) error
	ProvisionTenantMember(ctx context.Context, tenantID, roleID string, now time.Time) error
	AssignRoleByCode(ctx context.Context, tenantID, userID, code, grantedBy string, now time.Time) error
	FindByTenantCode(ctx context.Context, tenantID, code string) (domain.Role, error)
	ValidateTenantRoles(ctx context.Context, tenantID string, roleIDs []string) error
	BindInvitationRoles(ctx context.Context, invitationID, tenantID, userID, grantedBy string, now time.Time) error
	ListRoles(ctx context.Context, tenantID string, limit, offset int) ([]domain.Role, int64, error)
	FindRoleByID(ctx context.Context, tenantID, roleID string) (domain.Role, error)
	CreateRole(ctx context.Context, role domain.Role, permissionIDs []string, now time.Time) error
	UpdateRole(ctx context.Context, role domain.Role, now time.Time) error
	DeleteRole(ctx context.Context, tenantID, roleID string, now time.Time) error
	SetRolePermissions(ctx context.Context, tenantID, roleID string, permissionIDs []string, now time.Time) error
	ListBindings(ctx context.Context, tenantID, subjectID, roleID string, limit, offset int) ([]domain.RoleBinding, int64, error)
	CreateBinding(ctx context.Context, binding domain.RoleBinding) error
	DeleteBinding(ctx context.Context, tenantID, bindingID string, now time.Time) error
}

type UserReader interface {
	FindByID(ctx context.Context, id string) (identitydomain.User, error)
}

type PlatformAdminChecker interface {
	IsPlatformAdmin(ctx context.Context, userID string) (bool, error)
	Grant(ctx context.Context, userID, grantedBy string) error
	Revoke(ctx context.Context, userID string) error
	List(ctx context.Context, limit, offset int) ([]domain.PlatformAdmin, int64, error)
	Count(ctx context.Context) (int64, error)
}

type CatalogReader interface {
	FindPermission(ctx context.Context, permissionKey string) (applicationdomain.Permission, error)
	FindResourceType(ctx context.Context, appID, key string) (applicationdomain.ResourceType, error)
	FindPermissionsByIDs(ctx context.Context, ids []string) ([]applicationdomain.Permission, error)
	ListAllPermissions(ctx context.Context) ([]applicationdomain.Permission, error)
}

type AuditWriter interface {
	Record(ctx context.Context, event auditdomain.AuditEvent) error
}

type TxManager interface {
	WithTx(ctx context.Context, fn func(context.Context) error) error
}

type AccessOptions struct {
	Roles          RoleStore
	Access         domain.AccessRepository
	Users          UserReader
	PlatformAdmins PlatformAdminChecker
	Catalog        CatalogReader
	Audit          AuditWriter
	Tx             TxManager
	Clock          clock.Clock
}

// Service 编排租户角色、授权判定与资源 ACL 用例。
type Service struct {
	roles RoleStore
	opts  AccessOptions
}

// New 创建仅具备租户角色能力的 authz 服务。
func New(roles RoleStore) (*Service, error) {
	if roles == nil {
		return nil, fmt.Errorf("authz service: role store is required")
	}
	return &Service{roles: roles, opts: AccessOptions{Roles: roles}}, nil
}

// NewWithOptions 创建完整 authz 服务（角色、判定、资源 ACL、审计）。
func NewWithOptions(opts AccessOptions) (*Service, error) {
	if opts.Roles == nil || opts.Access == nil || opts.Users == nil || opts.PlatformAdmins == nil || opts.Catalog == nil {
		return nil, fmt.Errorf("authz service: roles, access, users, platform admin and catalog are required")
	}
	if opts.Clock == nil {
		opts.Clock = clock.System{}
	}
	return &Service{roles: opts.Roles, opts: opts}, nil
}

// ProvisionTenant 为租户创建 tenant_admin 系统角色与租户级权限。
func (s *Service) ProvisionTenant(ctx context.Context, tenantID string, now time.Time) error {
	adminRoleID, err := ids.New()
	if err != nil {
		return err
	}
	if err := s.roles.ProvisionTenantAdmin(ctx, tenantID, adminRoleID, now); err != nil {
		return err
	}
	memberRoleID, err := ids.New()
	if err != nil {
		return err
	}
	return s.roles.ProvisionTenantMember(ctx, tenantID, memberRoleID, now)
}

// AssignMemberRole 将租户默认 member 角色绑定给用户。
func (s *Service) AssignMemberRole(ctx context.Context, tenantID, userID, grantedBy string, now time.Time) error {
	return s.roles.AssignRoleByCode(ctx, tenantID, userID, "member", grantedBy, now)
}

func (s *Service) AssignRoleByCode(ctx context.Context, tenantID, userID, code, grantedBy string) error {
	return s.roles.AssignRoleByCode(ctx, tenantID, userID, code, grantedBy, s.now())
}

// ValidateTenantRoles 校验角色属于租户。
func (s *Service) ValidateTenantRoles(ctx context.Context, tenantID string, roleIDs []string) error {
	return s.roles.ValidateTenantRoles(ctx, tenantID, roleIDs)
}

// BindInvitationRoles 把邀请目标角色绑定给接受者。
func (s *Service) BindInvitationRoles(ctx context.Context, invitationID, tenantID, userID, grantedBy string, now time.Time) error {
	return s.roles.BindInvitationRoles(ctx, invitationID, tenantID, userID, grantedBy, now)
}

// FindRoleByCode 按租户与角色 code 查找角色。
func (s *Service) FindRoleByCode(ctx context.Context, tenantID, code string) (domain.Role, error) {
	return s.roles.FindByTenantCode(ctx, tenantID, code)
}
