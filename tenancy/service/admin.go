// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: 租户、成员与邀请管理用例（M4）
// +----------------------------------------------------------------------
package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	auditdomain "github.com/darkerjoe/lioniam/audit/domain"
	"github.com/darkerjoe/lioniam/platform/ids"
	"github.com/darkerjoe/lioniam/tenancy/domain"
)

type UpdateTenantInput struct {
	Name        *string
	Settings    []byte
	Status      *string
	ActorUserID string
}

func (s *Service) GetTenant(ctx context.Context, tenantID string) (domain.Tenant, error) {
	return s.opts.Tenants.FindByID(ctx, tenantID)
}

func (s *Service) ListTenants(ctx context.Context, status string, limit, offset int) ([]domain.Tenant, int64, error) {
	switch domain.TenantStatus(status) {
	case "", domain.TenantActive, domain.TenantDisabled, domain.TenantPendingDeletion, domain.TenantDeleted:
	default:
		return nil, 0, fmt.Errorf("invalid tenant status")
	}
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}
	return s.opts.Tenants.List(ctx, status, limit, offset)
}

func (s *Service) UpdateTenant(ctx context.Context, tenantID string, input UpdateTenantInput) (domain.Tenant, error) {
	now := s.now()
	var result domain.Tenant
	err := s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
		tenant, err := s.opts.Tenants.FindByID(txCtx, tenantID)
		if err != nil {
			return err
		}
		if input.Name != nil {
			name := strings.TrimSpace(*input.Name)
			if name == "" || utf8.RuneCountInString(name) > 100 {
				return fmt.Errorf("tenant name must be 1-100 characters")
			}
			tenant.Name = name
		}
		if input.Settings != nil {
			var settings map[string]any
			if err := json.Unmarshal(input.Settings, &settings); err != nil {
				return fmt.Errorf("tenant settings must be a JSON object")
			}
			tenant.Settings = input.Settings
		}
		if input.Status != nil {
			status := domain.TenantStatus(*input.Status)
			if status != domain.TenantActive && status != domain.TenantDisabled {
				return fmt.Errorf("invalid tenant status")
			}
			tenant.Status = status
		}
		tenant.UpdatedAt = now
		if err := s.opts.Tenants.Update(txCtx, tenant); err != nil {
			return err
		}
		if err := s.recordAudit(txCtx, auditdomain.AuditEvent{
			TenantID: tenant.ID, ActorType: actorTypeFor(input.ActorUserID), ActorID: input.ActorUserID,
			Action: "tenant.updated", TargetType: "tenant", TargetID: tenant.ID, Result: "success",
			Metadata: auditMetadata(map[string]any{"status": tenant.Status}),
		}); err != nil {
			return err
		}
		result = tenant
		return nil
	})
	return result, err
}

type AddMemberInput struct {
	TenantID    string
	UserID      string
	Email       string
	RoleIDs     []string
	ActorUserID string
}

type UpdateMemberInput struct {
	TenantID    string
	UserID      string
	Status      *string
	RoleIDs     *[]string
	ActorUserID string
}

func (s *Service) ListMembers(ctx context.Context, tenantID string, limit, offset int) ([]domain.MemberView, int64, error) {
	if _, err := s.opts.Tenants.FindByID(ctx, tenantID); err != nil {
		return nil, 0, err
	}
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}
	members, total, err := s.opts.Memberships.List(ctx, tenantID, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	result := make([]domain.MemberView, 0, len(members))
	for _, membership := range members {
		view := domain.MemberView{Membership: membership}
		if s.opts.Users != nil {
			user, err := s.opts.Users.FindByID(ctx, membership.UserID)
			if err != nil {
				return nil, 0, err
			}
			view.User = user
		}
		result = append(result, view)
	}
	return result, total, nil
}

func (s *Service) AddMember(ctx context.Context, input AddMemberInput) (domain.MemberView, error) {
	if s.opts.Users == nil {
		return domain.MemberView{}, fmt.Errorf("user directory is unavailable")
	}
	var user domain.UserSummary
	var err error
	if strings.TrimSpace(input.UserID) != "" {
		user, err = s.opts.Users.FindByID(ctx, input.UserID)
	} else if strings.TrimSpace(input.Email) != "" {
		user, err = s.opts.Users.FindByEmail(ctx, strings.ToLower(strings.TrimSpace(input.Email)))
	} else {
		return domain.MemberView{}, fmt.Errorf("user_id or email is required")
	}
	if err != nil {
		return domain.MemberView{}, err
	}
	if user.Status != "active" {
		return domain.MemberView{}, fmt.Errorf("user must be active")
	}
	if len(input.RoleIDs) > 0 && s.opts.Roles != nil {
		if err := s.opts.Roles.ValidateTenantRoles(ctx, input.TenantID, input.RoleIDs); err != nil {
			return domain.MemberView{}, err
		}
	}
	now := s.now()
	err = s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
		tenant, err := s.opts.Tenants.FindByID(txCtx, input.TenantID)
		if err != nil {
			return err
		}
		if tenant.Status != domain.TenantActive {
			return fmt.Errorf("tenant is not active")
		}
		existing, err := s.opts.Memberships.FindByTenantUser(txCtx, input.TenantID, user.ID)
		if err == nil {
			if existing.Status != domain.MembershipRemoved {
				return domain.ErrConflict
			}
			existing.Status = domain.MembershipActive
			existing.JoinedAt = &now
			existing.UpdatedAt = now
			if err := s.opts.Memberships.Update(txCtx, existing); err != nil {
				return err
			}
			if s.opts.Roles != nil {
				if err := s.opts.Roles.AssignMemberRole(txCtx, input.TenantID, user.ID, input.ActorUserID, now); err != nil {
					return err
				}
			}
		} else if errors.Is(err, domain.ErrNotFound) {
			if err := s.JoinTenant(txCtx, input.TenantID, user.ID, now); err != nil {
				return err
			}
		} else {
			return err
		}
		if len(input.RoleIDs) > 0 && s.opts.Roles != nil {
			if err := s.opts.Roles.AssignRoles(txCtx, input.TenantID, user.ID, input.RoleIDs, input.ActorUserID); err != nil {
				return err
			}
		}
		return s.recordAudit(txCtx, auditdomain.AuditEvent{
			TenantID: input.TenantID, ActorType: actorTypeFor(input.ActorUserID), ActorID: input.ActorUserID,
			Action: "member.added", TargetType: "user", TargetID: user.ID, Result: "success",
			Metadata: auditMetadata(map[string]any{"role_ids": input.RoleIDs}),
		})
	})
	if err != nil {
		return domain.MemberView{}, err
	}
	membership, err := s.opts.Memberships.FindByTenantUser(ctx, input.TenantID, user.ID)
	if err != nil {
		return domain.MemberView{}, err
	}
	return domain.MemberView{Membership: membership, User: user}, nil
}

func (s *Service) UpdateMember(ctx context.Context, input UpdateMemberInput) (domain.MemberView, error) {
	now := s.now()
	var view domain.MemberView
	err := s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
		membership, err := s.opts.Memberships.FindByTenantUser(txCtx, input.TenantID, input.UserID)
		if err != nil {
			return err
		}
		if membership.Status == domain.MembershipRemoved {
			return domain.ErrConflict
		}
		if input.Status != nil {
			status := domain.MembershipStatus(*input.Status)
			if status != domain.MembershipActive && status != domain.MembershipDisabled {
				return fmt.Errorf("invalid membership status")
			}
			membership.Status = status
			membership.UpdatedAt = now
			if err := s.opts.Memberships.Update(txCtx, membership); err != nil {
				return err
			}
		}
		if input.RoleIDs != nil && s.opts.Roles != nil {
			if err := s.opts.Roles.SetMemberRoles(txCtx, input.TenantID, input.UserID, *input.RoleIDs, input.ActorUserID, now); err != nil {
				return err
			}
		}
		if err := s.recordAudit(txCtx, auditdomain.AuditEvent{
			TenantID: input.TenantID, ActorType: actorTypeFor(input.ActorUserID), ActorID: input.ActorUserID,
			Action: "member.updated", TargetType: "user", TargetID: input.UserID, Result: "success",
		}); err != nil {
			return err
		}
		view = domain.MemberView{Membership: membership}
		if s.opts.Users != nil {
			user, err := s.opts.Users.FindByID(txCtx, input.UserID)
			if err != nil {
				return err
			}
			view.User = user
		}
		return nil
	})
	return view, err
}

func (s *Service) RemoveMember(ctx context.Context, tenantID, userID, actorUserID string) error {
	now := s.now()
	return s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
		membership, err := s.opts.Memberships.FindByTenantUser(txCtx, tenantID, userID)
		if err != nil {
			return err
		}
		if membership.Status == domain.MembershipRemoved {
			return nil
		}
		membership.Status = domain.MembershipRemoved
		membership.UpdatedAt = now
		if err := s.opts.Memberships.Update(txCtx, membership); err != nil {
			return err
		}
		if s.opts.Roles != nil {
			if err := s.opts.Roles.SetMemberRoles(txCtx, tenantID, userID, nil, actorUserID, now); err != nil {
				return err
			}
		}
		return s.recordAudit(txCtx, auditdomain.AuditEvent{
			TenantID: tenantID, ActorType: actorTypeFor(actorUserID), ActorID: actorUserID,
			Action: "member.removed", TargetType: "user", TargetID: userID, Result: "success",
		})
	})
}

func (s *Service) ListInvitations(ctx context.Context, tenantID, status string, limit, offset int) ([]domain.InvitationView, int64, error) {
	if _, err := s.opts.Tenants.FindByID(ctx, tenantID); err != nil {
		return nil, 0, err
	}
	switch domain.InvitationStatus(status) {
	case "", domain.InvitationPending, domain.InvitationAccepted, domain.InvitationRevoked, domain.InvitationExpired:
	default:
		return nil, 0, fmt.Errorf("invalid invitation status")
	}
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}
	invitations, total, err := s.opts.Invitations.List(ctx, tenantID, status, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	result := make([]domain.InvitationView, 0, len(invitations))
	for _, invitation := range invitations {
		roleIDs, err := s.opts.Invitations.RoleIDs(ctx, invitation.ID)
		if err != nil {
			return nil, 0, err
		}
		result = append(result, domain.InvitationView{Invitation: invitation, RoleIDs: roleIDs})
	}
	return result, total, nil
}

func (s *Service) GetInvitation(ctx context.Context, tenantID, invitationID string) (domain.InvitationView, error) {
	invitation, err := s.opts.Invitations.FindByID(ctx, invitationID)
	if err != nil {
		return domain.InvitationView{}, err
	}
	if tenantID != "" && invitation.TenantID != tenantID {
		return domain.InvitationView{}, domain.ErrNotFound
	}
	roleIDs, err := s.opts.Invitations.RoleIDs(ctx, invitation.ID)
	if err != nil {
		return domain.InvitationView{}, err
	}
	return domain.InvitationView{Invitation: invitation, RoleIDs: roleIDs}, nil
}

func (s *Service) RevokeInvitation(ctx context.Context, tenantID, invitationID, actorUserID string) (domain.InvitationView, error) {
	now := s.now()
	invitation, err := s.opts.Invitations.FindByID(ctx, invitationID)
	if err != nil {
		return domain.InvitationView{}, err
	}
	if invitation.TenantID != tenantID {
		return domain.InvitationView{}, domain.ErrNotFound
	}
	if err := s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
		if err := s.opts.Invitations.Revoke(txCtx, tenantID, invitationID, now); err != nil {
			return err
		}
		return s.recordAudit(txCtx, auditdomain.AuditEvent{
			TenantID: tenantID, ActorType: actorTypeFor(actorUserID), ActorID: actorUserID,
			Action: "invitation.revoked", TargetType: "invitation", TargetID: invitationID, Result: "success",
		})
	}); err != nil {
		return domain.InvitationView{}, err
	}
	return s.GetInvitation(ctx, tenantID, invitationID)
}

func (s *Service) recordAudit(ctx context.Context, event auditdomain.AuditEvent) error {
	if s.opts.Audit == nil {
		return nil
	}
	if event.ID == "" {
		id, err := ids.New()
		if err != nil {
			return err
		}
		event.ID = id
	}
	if event.OccurredAt.IsZero() {
		event.OccurredAt = s.now()
	}
	if event.Result == "" {
		event.Result = "success"
	}
	if len(event.Metadata) == 0 {
		event.Metadata = []byte(`{}`)
	}
	return s.opts.Audit.Record(ctx, event)
}

func actorTypeFor(userID string) string {
	if strings.TrimSpace(userID) == "" {
		return "system"
	}
	return "user"
}

func auditMetadata(value any) []byte {
	data, _ := json.Marshal(value)
	if len(data) == 0 {
		return []byte(`{}`)
	}
	return data
}
