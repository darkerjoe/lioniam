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

	"github.com/darkerjoe/lioniam/authz/domain"
	"github.com/darkerjoe/lioniam/platform/ids"
)

// RoleStore 是角色仓储端口。
type RoleStore interface {
	ProvisionTenantAdmin(ctx context.Context, tenantID, roleID string, now time.Time) error
	FindByTenantCode(ctx context.Context, tenantID, code string) (domain.Role, error)
	ValidateTenantRoles(ctx context.Context, tenantID string, roleIDs []string) error
	BindInvitationRoles(ctx context.Context, invitationID, tenantID, userID, grantedBy string, now time.Time) error
}

// Service 编排租户角色种子与邀请角色绑定。
type Service struct {
	roles RoleStore
}

// New 创建 authz 服务。
func New(roles RoleStore) (*Service, error) {
	if roles == nil {
		return nil, fmt.Errorf("authz service: role store is required")
	}
	return &Service{roles: roles}, nil
}

// ProvisionTenant 为租户创建 tenant_admin 系统角色与租户级权限。
func (s *Service) ProvisionTenant(ctx context.Context, tenantID string, now time.Time) error {
	roleID, err := ids.New()
	if err != nil {
		return err
	}
	return s.roles.ProvisionTenantAdmin(ctx, tenantID, roleID, now)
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
