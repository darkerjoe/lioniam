// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: 管理后台角色、绑定与 ACL 用例（M4）
// +----------------------------------------------------------------------
package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	applicationdomain "github.com/darkerjoe/lioniam/application/domain"
	auditdomain "github.com/darkerjoe/lioniam/audit/domain"
	"github.com/darkerjoe/lioniam/authz/domain"
	identitydomain "github.com/darkerjoe/lioniam/identity/domain"
	"github.com/darkerjoe/lioniam/platform/ids"
	"github.com/google/uuid"
)

var roleCodePattern = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)

type AdminTenant struct {
	TenantID    string
	Name        string
	Admin       bool
	Permissions []string
}

type AdminContext struct {
	UserID        string
	DisplayName   string
	PlatformAdmin bool
	Tenants       []AdminTenant
}

type RoleCreateInput struct {
	ActorUserID   string
	TenantID      string
	Code          string
	Name          string
	Description   string
	PermissionIDs []string
}

type RoleUpdateInput struct {
	ActorUserID string
	TenantID    string
	RoleID      string
	Name        string
	Description string
}

type RolePermissionsInput struct {
	ActorUserID   string
	TenantID      string
	RoleID        string
	PermissionIDs []string
}

type BindingCreateInput struct {
	ActorUserID string
	TenantID    string
	SubjectType string
	SubjectID   string
	RoleID      string
}

func (s *Service) CheckPlatformAdmin(ctx context.Context, userID string) error {
	if s.opts.Users == nil || s.opts.PlatformAdmins == nil {
		return fmt.Errorf("authz service: admin dependencies are not configured")
	}
	user, err := s.opts.Users.FindByID(ctx, userID)
	if err != nil || user.Status() != identitydomain.UserActive {
		return domain.ErrUserInactive
	}
	platformAdmin, err := s.opts.PlatformAdmins.IsPlatformAdmin(ctx, userID)
	if err != nil {
		return err
	}
	if !platformAdmin {
		return domain.ErrForbidden
	}
	return nil
}

func (s *Service) CheckTenantPermission(ctx context.Context, userID, tenantID, permissionKey string) error {
	if s.opts.Users == nil || s.opts.PlatformAdmins == nil || s.opts.Access == nil {
		return fmt.Errorf("authz service: admin dependencies are not configured")
	}
	if _, err := uuid.Parse(tenantID); err != nil {
		return domain.ErrTenantUnavailable
	}
	user, err := s.opts.Users.FindByID(ctx, userID)
	if err != nil || user.Status() != identitydomain.UserActive {
		return domain.ErrUserInactive
	}
	active, err := s.opts.Access.TenantActive(ctx, tenantID)
	if err != nil {
		return err
	}
	if !active {
		return domain.ErrTenantUnavailable
	}
	platformAdmin, err := s.opts.PlatformAdmins.IsPlatformAdmin(ctx, userID)
	if err != nil {
		return err
	}
	if platformAdmin {
		return nil
	}
	tenantIDs, _, err := s.opts.Access.ListActiveTenants(ctx, userID)
	if err != nil {
		return err
	}
	if !containsString(tenantIDs, tenantID) {
		return domain.ErrTenantForbidden
	}
	allowed, err := s.opts.Access.HasRolePermission(ctx, tenantID, userID, permissionKey)
	if err != nil {
		return err
	}
	if !allowed {
		return domain.ErrForbidden
	}
	return nil
}

func (s *Service) AdminContext(ctx context.Context, userID string) (AdminContext, error) {
	if s.opts.Users == nil || s.opts.Access == nil || s.opts.PlatformAdmins == nil {
		return AdminContext{}, fmt.Errorf("authz service: admin dependencies are not configured")
	}
	user, err := s.opts.Users.FindByID(ctx, userID)
	if err != nil || user.Status() != identitydomain.UserActive {
		return AdminContext{}, domain.ErrUserInactive
	}
	platformAdmin, err := s.opts.PlatformAdmins.IsPlatformAdmin(ctx, userID)
	if err != nil {
		return AdminContext{}, err
	}
	access, err := s.opts.Access.ListAdminAccess(ctx, userID, platformAdmin)
	if err != nil {
		return AdminContext{}, err
	}
	tenants := make([]AdminTenant, 0, len(access))
	for _, item := range access {
		if !platformAdmin && len(item.Permissions) == 0 {
			continue
		}
		tenants = append(tenants, AdminTenant{TenantID: item.TenantID, Name: item.Name, Admin: true, Permissions: item.Permissions})
	}
	if !platformAdmin && len(tenants) == 0 {
		return AdminContext{}, domain.ErrForbidden
	}
	return AdminContext{UserID: user.ID(), DisplayName: user.DisplayName(), PlatformAdmin: platformAdmin, Tenants: tenants}, nil
}

func (s *Service) ListPermissionCatalog(ctx context.Context, actorUserID, tenantID, appID string) ([]applicationdomain.Permission, error) {
	if tenantID == "" {
		if err := s.CheckPlatformAdmin(ctx, actorUserID); err != nil {
			return nil, err
		}
	} else {
		if err := s.CheckTenantPermission(ctx, actorUserID, tenantID, "iam.role.manage"); err != nil {
			if grantErr := s.CheckTenantPermission(ctx, actorUserID, tenantID, "iam.grant.manage"); grantErr != nil {
				return nil, err
			}
		}
	}
	permissions, err := s.opts.Catalog.ListAllPermissions(ctx)
	if err != nil {
		return nil, err
	}
	if appID == "" {
		return permissions, nil
	}
	result := make([]applicationdomain.Permission, 0, len(permissions))
	for _, permission := range permissions {
		if permission.AppID == appID {
			result = append(result, permission)
		}
	}
	return result, nil
}

func (s *Service) ListPlatformAdmins(ctx context.Context, actorUserID string, limit, offset int) ([]domain.PlatformAdmin, int64, error) {
	if err := s.CheckPlatformAdmin(ctx, actorUserID); err != nil {
		return nil, 0, err
	}
	if s.opts.PlatformAdmins == nil {
		return nil, 0, fmt.Errorf("authz service: platform admin store is not configured")
	}
	return s.opts.PlatformAdmins.List(ctx, limit, offset)
}

func (s *Service) GrantPlatformAdmin(ctx context.Context, actorUserID, targetUserID string) (domain.PlatformAdmin, error) {
	if err := s.CheckPlatformAdmin(ctx, actorUserID); err != nil {
		return domain.PlatformAdmin{}, err
	}
	if _, err := uuid.Parse(targetUserID); err != nil {
		return domain.PlatformAdmin{}, domain.ErrNotFound
	}
	target, err := s.opts.Users.FindByID(ctx, targetUserID)
	if err != nil || target.Status() != identitydomain.UserActive {
		return domain.PlatformAdmin{}, domain.ErrNotFound
	}
	already, err := s.opts.PlatformAdmins.IsPlatformAdmin(ctx, targetUserID)
	if err != nil {
		return domain.PlatformAdmin{}, err
	}
	if already {
		return domain.PlatformAdmin{
			UserID: targetUserID, GrantedByUserID: actorUserID, DisplayName: target.DisplayName(), Email: target.Email(),
		}, nil
	}
	now := s.now()
	if err := s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
		if err := s.opts.PlatformAdmins.Grant(txCtx, targetUserID, actorUserID); err != nil {
			return err
		}
		if err := s.opts.Access.IncrementAllRevisions(txCtx, now); err != nil {
			return err
		}
		return s.recordAudit(txCtx, auditdomain.AuditEvent{
			ActorType: "user", ActorID: actorUserID, Action: "platform_admin.granted",
			TargetType: "user", TargetID: targetUserID, Result: "success",
		})
	}); err != nil {
		return domain.PlatformAdmin{}, err
	}
	return domain.PlatformAdmin{
		UserID: targetUserID, GrantedByUserID: actorUserID, CreatedAt: now,
		DisplayName: target.DisplayName(), Email: target.Email(),
	}, nil
}

func (s *Service) RevokePlatformAdmin(ctx context.Context, actorUserID, targetUserID string) error {
	if err := s.CheckPlatformAdmin(ctx, actorUserID); err != nil {
		return err
	}
	if _, err := uuid.Parse(targetUserID); err != nil {
		return domain.ErrNotFound
	}
	isAdmin, err := s.opts.PlatformAdmins.IsPlatformAdmin(ctx, targetUserID)
	if err != nil {
		return err
	}
	if !isAdmin {
		return domain.ErrNotFound
	}
	count, err := s.opts.PlatformAdmins.Count(ctx)
	if err != nil {
		return err
	}
	if count <= 1 {
		return fmt.Errorf("%w: cannot remove the last platform administrator", domain.ErrConflict)
	}
	now := s.now()
	return s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
		if err := s.opts.PlatformAdmins.Revoke(txCtx, targetUserID); err != nil {
			return err
		}
		if err := s.opts.Access.IncrementAllRevisions(txCtx, now); err != nil {
			return err
		}
		return s.recordAudit(txCtx, auditdomain.AuditEvent{
			ActorType: "user", ActorID: actorUserID, Action: "platform_admin.revoked",
			TargetType: "user", TargetID: targetUserID, Result: "success",
		})
	})
}

// SetMemberRoles 用于成员角色集合全量替换（租户成员管理内部端口）。
func (s *Service) SetMemberRoles(ctx context.Context, tenantID, userID string, roleIDs []string, grantedBy string, now time.Time) error {
	if len(roleIDs) > 0 {
		if err := s.roles.ValidateTenantRoles(ctx, tenantID, roleIDs); err != nil {
			return err
		}
	}
	if now.IsZero() {
		now = s.now()
	}
	return s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
		existing, _, err := s.roles.ListBindings(txCtx, tenantID, userID, "", 1000, 0)
		if err != nil {
			return err
		}
		for _, binding := range existing {
			if err := s.roles.DeleteBinding(txCtx, tenantID, binding.ID, now); err != nil && !errors.Is(err, domain.ErrNotFound) {
				return err
			}
		}
		for _, roleID := range roleIDs {
			bindingID, err := ids.New()
			if err != nil {
				return err
			}
			if err := s.roles.CreateBinding(txCtx, domain.RoleBinding{
				ID: bindingID, TenantID: tenantID, SubjectType: "user", SubjectID: userID,
				RoleID: roleID, GrantedByUserID: grantedBy, CreatedAt: now,
			}); err != nil && !errors.Is(err, domain.ErrConflict) {
				return err
			}
		}
		return nil
	})
}

// AssignRoles 由可信用例（如注册审批）批量绑定已校验的租户角色；重复绑定幂等忽略。
func (s *Service) AssignRoles(ctx context.Context, tenantID, userID string, roleIDs []string, grantedBy string) error {
	if len(roleIDs) == 0 {
		return nil
	}
	if err := s.roles.ValidateTenantRoles(ctx, tenantID, roleIDs); err != nil {
		return err
	}
	now := s.now()
	return s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
		for _, roleID := range roleIDs {
			bindingID, err := ids.New()
			if err != nil {
				return err
			}
			binding := domain.RoleBinding{
				ID: bindingID, TenantID: tenantID, SubjectType: "user", SubjectID: userID,
				RoleID: roleID, GrantedByUserID: grantedBy, CreatedAt: now,
			}
			if err := s.roles.CreateBinding(txCtx, binding); err != nil {
				if errors.Is(err, domain.ErrConflict) {
					continue
				}
				return err
			}
			if err := s.recordAudit(txCtx, auditdomain.AuditEvent{
				TenantID: tenantID, ActorType: "user", ActorID: grantedBy,
				Action: "role_binding.created", TargetType: "role_binding", TargetID: bindingID, Result: "success",
				Metadata: auditJSON(map[string]any{"subject_id": userID, "role_id": roleID}),
			}); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Service) ListRoles(ctx context.Context, actorUserID, tenantID string, limit, offset int) ([]domain.Role, int64, error) {
	if err := s.CheckTenantPermission(ctx, actorUserID, tenantID, "iam.role.manage"); err != nil {
		return nil, 0, err
	}
	return s.roles.ListRoles(ctx, tenantID, limit, offset)
}

func (s *Service) GetRole(ctx context.Context, actorUserID, tenantID, roleID string) (domain.Role, error) {
	if err := s.CheckTenantPermission(ctx, actorUserID, tenantID, "iam.role.manage"); err != nil {
		return domain.Role{}, err
	}
	if _, err := uuid.Parse(roleID); err != nil {
		return domain.Role{}, domain.ErrNotFound
	}
	return s.roles.FindRoleByID(ctx, tenantID, roleID)
}

func (s *Service) CreateRole(ctx context.Context, input RoleCreateInput) (domain.Role, error) {
	if err := s.CheckTenantPermission(ctx, input.ActorUserID, input.TenantID, "iam.role.manage"); err != nil {
		return domain.Role{}, err
	}
	code := strings.TrimSpace(input.Code)
	name := strings.TrimSpace(input.Name)
	if !roleCodePattern.MatchString(code) {
		return domain.Role{}, fmt.Errorf("role code is invalid")
	}
	if name == "" || utf8.RuneCountInString(name) > 100 {
		return domain.Role{}, fmt.Errorf("role name must be 1-100 characters")
	}
	permissions, err := s.validateRolePermissions(ctx, input.PermissionIDs, false)
	if err != nil {
		return domain.Role{}, err
	}
	roleID, err := ids.New()
	if err != nil {
		return domain.Role{}, err
	}
	now := s.now()
	role := domain.Role{
		ID: roleID, TenantID: input.TenantID, Code: code, Name: name, Description: strings.TrimSpace(input.Description),
		IsSystem: false, PermissionIDs: permissionIDs(permissions), CreatedAt: now, UpdatedAt: now,
	}
	if err := s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
		if err := s.roles.CreateRole(txCtx, role, role.PermissionIDs, now); err != nil {
			return err
		}
		metadata, err := json.Marshal(map[string]any{
			"code": code, "name": name, "permission_ids": role.PermissionIDs,
		})
		if err != nil {
			return err
		}
		return s.recordAudit(txCtx, auditdomain.AuditEvent{
			TenantID: input.TenantID, ActorType: "user", ActorID: input.ActorUserID,
			Action: "role.created", TargetType: "role", TargetID: roleID, Result: "success", Metadata: metadata,
		})
	}); err != nil {
		return domain.Role{}, err
	}
	role.PermissionIDs = permissionIDs(permissions)
	return role, nil
}

func (s *Service) UpdateRole(ctx context.Context, input RoleUpdateInput) (domain.Role, error) {
	if err := s.CheckTenantPermission(ctx, input.ActorUserID, input.TenantID, "iam.role.manage"); err != nil {
		return domain.Role{}, err
	}
	role, err := s.roles.FindRoleByID(ctx, input.TenantID, input.RoleID)
	if err != nil {
		return domain.Role{}, err
	}
	if role.IsSystem {
		return domain.Role{}, domain.ErrForbidden
	}
	name := strings.TrimSpace(input.Name)
	if name == "" || utf8.RuneCountInString(name) > 100 {
		return domain.Role{}, fmt.Errorf("role name must be 1-100 characters")
	}
	role.Name = name
	role.Description = strings.TrimSpace(input.Description)
	now := s.now()
	if err := s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
		if err := s.roles.UpdateRole(txCtx, role, now); err != nil {
			return err
		}
		return s.recordAudit(txCtx, auditdomain.AuditEvent{
			TenantID: input.TenantID, ActorType: "user", ActorID: input.ActorUserID,
			Action: "role.updated", TargetType: "role", TargetID: role.ID, Result: "success",
			Metadata: auditJSON(map[string]any{"name": role.Name}),
		})
	}); err != nil {
		return domain.Role{}, err
	}
	role.UpdatedAt = now
	return role, nil
}

func (s *Service) DeleteRole(ctx context.Context, actorUserID, tenantID, roleID string) error {
	if err := s.CheckTenantPermission(ctx, actorUserID, tenantID, "iam.role.manage"); err != nil {
		return err
	}
	role, err := s.roles.FindRoleByID(ctx, tenantID, roleID)
	if err != nil {
		return err
	}
	if role.IsSystem {
		return domain.ErrForbidden
	}
	now := s.now()
	return s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
		if err := s.roles.DeleteRole(txCtx, tenantID, roleID, now); err != nil {
			return err
		}
		return s.recordAudit(txCtx, auditdomain.AuditEvent{
			TenantID: tenantID, ActorType: "user", ActorID: actorUserID,
			Action: "role.deleted", TargetType: "role", TargetID: roleID, Result: "success",
			Metadata: auditJSON(map[string]any{"code": role.Code}),
		})
	})
}

func (s *Service) SetRolePermissions(ctx context.Context, input RolePermissionsInput) (domain.Role, error) {
	if err := s.CheckTenantPermission(ctx, input.ActorUserID, input.TenantID, "iam.role.manage"); err != nil {
		return domain.Role{}, err
	}
	role, err := s.roles.FindRoleByID(ctx, input.TenantID, input.RoleID)
	if err != nil {
		return domain.Role{}, err
	}
	if role.IsSystem {
		return domain.Role{}, domain.ErrForbidden
	}
	permissions, err := s.validateRolePermissions(ctx, input.PermissionIDs, false)
	if err != nil {
		return domain.Role{}, err
	}
	now := s.now()
	if err := s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
		if err := s.roles.SetRolePermissions(txCtx, input.TenantID, input.RoleID, permissionIDs(permissions), now); err != nil {
			return err
		}
		return s.recordAudit(txCtx, auditdomain.AuditEvent{
			TenantID: input.TenantID, ActorType: "user", ActorID: input.ActorUserID,
			Action: "role.permissions_updated", TargetType: "role", TargetID: input.RoleID, Result: "success",
			Metadata: auditJSON(map[string]any{"permission_ids": permissionIDs(permissions)}),
		})
	}); err != nil {
		return domain.Role{}, err
	}
	role.PermissionIDs = permissionIDs(permissions)
	role.UpdatedAt = now
	return role, nil
}

func (s *Service) ListBindings(ctx context.Context, actorUserID, tenantID, subjectID, roleID string, limit, offset int) ([]domain.RoleBinding, int64, error) {
	if err := s.CheckTenantPermission(ctx, actorUserID, tenantID, "iam.role.manage"); err != nil {
		return nil, 0, err
	}
	return s.roles.ListBindings(ctx, tenantID, subjectID, roleID, limit, offset)
}

func (s *Service) CreateBinding(ctx context.Context, input BindingCreateInput) (domain.RoleBinding, error) {
	if err := s.CheckTenantPermission(ctx, input.ActorUserID, input.TenantID, "iam.role.manage"); err != nil {
		return domain.RoleBinding{}, err
	}
	if input.SubjectType == "" {
		input.SubjectType = "user"
	}
	if input.SubjectType != "user" {
		return domain.RoleBinding{}, fmt.Errorf("subject_type must be user")
	}
	if _, err := uuid.Parse(input.SubjectID); err != nil {
		return domain.RoleBinding{}, domain.ErrNotFound
	}
	subject, err := s.opts.Users.FindByID(ctx, input.SubjectID)
	if err != nil || subject.Status() != identitydomain.UserActive {
		return domain.RoleBinding{}, domain.ErrNotFound
	}
	if _, err := s.roles.FindRoleByID(ctx, input.TenantID, input.RoleID); err != nil {
		return domain.RoleBinding{}, err
	}
	bindingID, err := ids.New()
	if err != nil {
		return domain.RoleBinding{}, err
	}
	now := s.now()
	binding := domain.RoleBinding{
		ID: bindingID, TenantID: input.TenantID, SubjectType: input.SubjectType, SubjectID: input.SubjectID,
		RoleID: input.RoleID, GrantedByUserID: input.ActorUserID, CreatedAt: now,
	}
	if err := s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
		if err := s.roles.CreateBinding(txCtx, binding); err != nil {
			return err
		}
		return s.recordAudit(txCtx, auditdomain.AuditEvent{
			TenantID: input.TenantID, ActorType: "user", ActorID: input.ActorUserID,
			Action: "role_binding.created", TargetType: "role_binding", TargetID: bindingID, Result: "success",
			Metadata: auditJSON(map[string]any{"subject_id": input.SubjectID, "role_id": input.RoleID}),
		})
	}); err != nil {
		return domain.RoleBinding{}, err
	}
	return binding, nil
}

func (s *Service) DeleteBinding(ctx context.Context, actorUserID, tenantID, bindingID string) error {
	if err := s.CheckTenantPermission(ctx, actorUserID, tenantID, "iam.role.manage"); err != nil {
		return err
	}
	now := s.now()
	return s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
		if err := s.roles.DeleteBinding(txCtx, tenantID, bindingID, now); err != nil {
			return err
		}
		return s.recordAudit(txCtx, auditdomain.AuditEvent{
			TenantID: tenantID, ActorType: "user", ActorID: actorUserID,
			Action: "role_binding.deleted", TargetType: "role_binding", TargetID: bindingID, Result: "success",
		})
	})
}

func (s *Service) ListAdminGrants(ctx context.Context, actorUserID, tenantID string, limit, offset int) ([]domain.ResourceGrant, int64, error) {
	if err := s.CheckTenantPermission(ctx, actorUserID, tenantID, "iam.grant.manage"); err != nil {
		return nil, 0, err
	}
	filter := domain.GrantFilter{TenantID: tenantID, Limit: limit, Offset: offset}
	grants, err := s.opts.Access.ListGrants(ctx, filter)
	if err != nil {
		return nil, 0, err
	}
	total, err := s.opts.Access.CountGrants(ctx, filter)
	if err != nil {
		return nil, 0, err
	}
	return grants, total, nil
}

func (s *Service) CreateAdminGrant(ctx context.Context, actorUserID string, input GrantInput) (domain.ResourceGrant, error) {
	if err := s.CheckTenantPermission(ctx, actorUserID, input.TenantID, "iam.grant.manage"); err != nil {
		return domain.ResourceGrant{}, err
	}
	permission, err := s.opts.Catalog.FindPermission(ctx, input.PermissionKey)
	if err != nil {
		if errors.Is(err, applicationdomain.ErrNotFound) {
			return domain.ResourceGrant{}, domain.ErrPermissionNotFound
		}
		return domain.ResourceGrant{}, err
	}
	if permission.ResourceType != input.ResourceType {
		return domain.ResourceGrant{}, domain.ErrResourceTypeMismatch
	}
	if input.SubjectType == "" {
		input.SubjectType = "user"
	}
	if input.SubjectType != "user" {
		return domain.ResourceGrant{}, fmt.Errorf("resource grant subject_type must be user")
	}
	if _, err := uuid.Parse(input.SubjectID); err != nil {
		return domain.ResourceGrant{}, fmt.Errorf("invalid subject_id")
	}
	subject, err := s.opts.Users.FindByID(ctx, input.SubjectID)
	if err != nil || subject.Status() != identitydomain.UserActive {
		return domain.ResourceGrant{}, fmt.Errorf("grant subject is not active")
	}
	now := s.now()
	if input.ExpiresAt != nil && !input.ExpiresAt.After(now) {
		return domain.ResourceGrant{}, fmt.Errorf("expires_at must be in the future")
	}
	grantID, err := ids.New()
	if err != nil {
		return domain.ResourceGrant{}, err
	}
	grant := domain.ResourceGrant{
		ID: grantID, TenantID: input.TenantID, ResourceType: input.ResourceType, ResourceID: input.ResourceID,
		SubjectType: input.SubjectType, SubjectID: input.SubjectID, PermissionKey: input.PermissionKey,
		GrantedByUserID: actorUserID, ExpiresAt: input.ExpiresAt, CreatedAt: now,
	}
	if err := s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
		if err := s.opts.Access.CreateGrant(txCtx, grant); err != nil {
			return err
		}
		if err := s.opts.Access.IncrementRevision(txCtx, grant.TenantID, now); err != nil {
			return err
		}
		return s.recordAudit(txCtx, auditdomain.AuditEvent{
			TenantID: grant.TenantID, AppID: permission.AppID, ActorType: "user", ActorID: actorUserID,
			Action: "grant.created", TargetType: "resource_grant", TargetID: grant.ID, Result: "success",
			Metadata: grantAuditMetadata(grant, input.ActingUserID),
		})
	}); err != nil {
		return domain.ResourceGrant{}, err
	}
	return grant, nil
}

func (s *Service) DeleteAdminGrant(ctx context.Context, actorUserID, tenantID, grantID string) error {
	if err := s.CheckTenantPermission(ctx, actorUserID, tenantID, "iam.grant.manage"); err != nil {
		return err
	}
	grant, err := s.opts.Access.FindGrantByID(ctx, grantID)
	if err != nil {
		return err
	}
	if grant.TenantID != tenantID {
		return domain.ErrGrantNotFound
	}
	now := s.now()
	return s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
		if err := s.opts.Access.DeleteGrant(txCtx, grantID); err != nil {
			return err
		}
		if err := s.opts.Access.IncrementRevision(txCtx, tenantID, now); err != nil {
			return err
		}
		return s.recordAudit(txCtx, auditdomain.AuditEvent{
			TenantID: tenantID, ActorType: "user", ActorID: actorUserID,
			Action: "grant.deleted", TargetType: "resource_grant", TargetID: grantID, Result: "success",
			Metadata: grantAuditMetadata(grant, ""),
		})
	})
}

func (s *Service) validateRolePermissions(ctx context.Context, permissionIDs []string, allowSystem bool) ([]applicationdomain.Permission, error) {
	if len(permissionIDs) == 0 {
		return []applicationdomain.Permission{}, nil
	}
	seen := map[string]struct{}{}
	unique := make([]string, 0, len(permissionIDs))
	for _, id := range permissionIDs {
		if _, ok := seen[id]; ok {
			continue
		}
		if _, err := uuid.Parse(id); err != nil {
			return nil, domain.ErrPermissionNotFound
		}
		seen[id] = struct{}{}
		unique = append(unique, id)
	}
	permissions, err := s.opts.Catalog.FindPermissionsByIDs(ctx, unique)
	if err != nil {
		return nil, err
	}
	if len(permissions) != len(unique) {
		return nil, domain.ErrPermissionNotFound
	}
	for _, permission := range permissions {
		if !allowSystem && strings.HasPrefix(permission.PermissionKey, "iam.") {
			return nil, domain.ErrForbidden
		}
	}
	return permissions, nil
}

func permissionIDs(permissions []applicationdomain.Permission) []string {
	result := make([]string, 0, len(permissions))
	for _, permission := range permissions {
		result = append(result, permission.ID)
	}
	return result
}

func auditJSON(value any) []byte {
	data, _ := json.Marshal(value)
	return data
}
