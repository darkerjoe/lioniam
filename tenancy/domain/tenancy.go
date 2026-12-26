// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: 租户、成员与邀请领域模型及仓储端口（M2）
// +----------------------------------------------------------------------
package domain

import (
	"context"
	"errors"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/darkerjoe/liongo/ddd/domain/event"
	platformdomain "github.com/darkerjoe/lioniam/platform/domain"
	"github.com/google/uuid"
)

// ErrNotFound 表示租户/成员/邀请不存在。
var ErrNotFound = errors.New("tenancy: not found")

// ErrConflict 表示租户/成员/邀请状态冲突。
var ErrConflict = errors.New("tenancy: conflict")

// TenantStatus 是租户状态。
type TenantStatus string

const (
	TenantActive          TenantStatus = "active"
	TenantDisabled        TenantStatus = "disabled"
	TenantPendingDeletion TenantStatus = "pending_deletion"
	TenantDeleted         TenantStatus = "deleted"
)

// Tenant 是租户聚合根。字段保持私有，通过构造函数和更新方法维护不变量。
type Tenant struct {
	id        string
	name      string
	slug      string
	status    TenantStatus
	createdAt time.Time
	updatedAt time.Time
	deletedAt *time.Time
	events    []event.Event
}

type NewTenantParams struct {
	ID        string
	Name      string
	Slug      string
	Status    TenantStatus
	CreatedAt time.Time
	UpdatedAt time.Time
	DeletedAt *time.Time
}

type TenantUpdate struct {
	Name      *string
	Status    *TenantStatus
	UpdatedAt time.Time
}

func NewTenant(params NewTenantParams) (Tenant, error) {
	tenant := Tenant{
		id:        strings.TrimSpace(params.ID),
		name:      strings.TrimSpace(params.Name),
		status:    params.Status,
		createdAt: params.CreatedAt,
		updatedAt: params.UpdatedAt,
	}
	slug, err := platformdomain.ParseSlug(params.Slug, platformdomain.SlugOptions{
		Field: "slug", CodePrefix: "tenant", MaxLength: 64,
	})
	if err != nil {
		return Tenant{}, err
	}
	tenant.slug = slug
	if params.DeletedAt != nil {
		deletedAt := *params.DeletedAt
		tenant.deletedAt = &deletedAt
	}
	if err := tenant.validate(); err != nil {
		return Tenant{}, err
	}
	return tenant, nil
}

func (t Tenant) validate() error {
	if _, err := uuid.Parse(t.id); err != nil {
		return platformdomain.Validation("id", "tenant.id.invalid", "tenant id must be a UUID")
	}
	if count := utf8.RuneCountInString(t.name); count < 1 || count > 100 {
		return platformdomain.Validation("name", "tenant.name.invalid", "tenant name must be 1-100 characters")
	}
	if t.slug == "" || len(t.slug) > 64 {
		return platformdomain.Validation("slug", "tenant.slug.invalid", "tenant slug must be 1-64 characters")
	}
	switch t.status {
	case TenantActive, TenantDisabled, TenantPendingDeletion, TenantDeleted:
	default:
		return platformdomain.Validation("status", "tenant.status.invalid", "invalid tenant status")
	}
	if t.createdAt.IsZero() || t.updatedAt.IsZero() {
		return platformdomain.Validation("created_at", "tenant.timestamp.required", "tenant timestamps are required")
	}
	if t.updatedAt.Before(t.createdAt) {
		return platformdomain.Validation("updated_at", "tenant.timestamp.invalid", "updated_at must not be before created_at")
	}
	return nil
}

// Update 返回租户新状态；ID、slug、创建时间和删除标记不可通过此方法修改。
func (t Tenant) Update(input TenantUpdate) (Tenant, error) {
	updated := t
	if input.Name != nil {
		updated.name = strings.TrimSpace(*input.Name)
	}
	if input.Status != nil {
		if *input.Status != TenantActive && *input.Status != TenantDisabled {
			return Tenant{}, platformdomain.Validation("status", "tenant.status.invalid", "tenant status must be active or disabled")
		}
		updated.status = *input.Status
	}
	updated.updatedAt = input.UpdatedAt
	if err := updated.validate(); err != nil {
		return Tenant{}, err
	}
	if updated.name != t.name {
		updated = updated.withEvent(TenantUpdated{tenantEventBase{
			data: newTenantEventData(updated, input.UpdatedAt), occurredOn: input.UpdatedAt,
		}})
	}
	if updated.status != t.status {
		var statusEvent event.Event = TenantEnabledEvent{tenantEventBase{
			data: newTenantEventData(updated, input.UpdatedAt), occurredOn: input.UpdatedAt,
		}}
		if updated.status == TenantDisabled {
			statusEvent = TenantDisabledEvent{tenantEventBase{
				data: newTenantEventData(updated, input.UpdatedAt), occurredOn: input.UpdatedAt,
			}}
		}
		updated = updated.withEvent(statusEvent)
	}
	return updated, nil
}

// RecordCreated 记录租户创建事件。构造函数同时用于仓储重建，因此创建事件由创建用例显式记录。
func (t Tenant) RecordCreated(occurredOn time.Time) Tenant {
	if occurredOn.IsZero() {
		occurredOn = t.updatedAt
	}
	return t.withEvent(TenantCreated{tenantEventBase{
		data: newTenantEventData(t, occurredOn), occurredOn: occurredOn,
	}})
}

// Events 返回聚合已记录的领域事件副本。
func (t Tenant) Events() []event.Event {
	return platformdomain.CloneSlice(t.events)
}

// ClearEvents 返回清空事件后的聚合副本。
func (t Tenant) ClearEvents() Tenant {
	t.events = nil
	return t
}

func (t Tenant) withEvent(domainEvent event.Event) Tenant {
	events := make([]event.Event, len(t.events), len(t.events)+1)
	copy(events, t.events)
	t.events = append(events, domainEvent)
	return t
}

func (t Tenant) ID() string           { return t.id }
func (t Tenant) Name() string         { return t.name }
func (t Tenant) Slug() string         { return t.slug }
func (t Tenant) Status() TenantStatus { return t.status }
func (t Tenant) CreatedAt() time.Time { return t.createdAt }
func (t Tenant) UpdatedAt() time.Time { return t.updatedAt }
func (t Tenant) DeletedAt() *time.Time {
	if t.deletedAt == nil {
		return nil
	}
	value := *t.deletedAt
	return &value
}

// MembershipStatus 是成员状态。
type MembershipStatus string

const (
	MembershipActive   MembershipStatus = "active"
	MembershipDisabled MembershipStatus = "disabled"
	MembershipRemoved  MembershipStatus = "removed"
)

// Membership 是用户与租户的关系。
type Membership struct {
	ID        string
	TenantID  string
	UserID    string
	Status    MembershipStatus
	IsHome    bool
	JoinedAt  *time.Time
	CreatedAt time.Time
	UpdatedAt time.Time
}

// InvitationStatus 是邀请状态。
type InvitationStatus string

const (
	InvitationPending  InvitationStatus = "pending"
	InvitationAccepted InvitationStatus = "accepted"
	InvitationRevoked  InvitationStatus = "revoked"
	InvitationExpired  InvitationStatus = "expired"
)

// Invitation 是租户邀请。
type Invitation struct {
	ID               string
	TenantID         string
	Email            string
	TokenHash        string
	Status           InvitationStatus
	InvitedByUserID  string
	AcceptedByUserID string
	ExpiresAt        time.Time
	CreatedAt        time.Time
	AcceptedAt       *time.Time
	RevokedAt        *time.Time
}

type UserSummary struct {
	ID          string
	Email       string
	DisplayName string
	Status      string
}

type MemberView struct {
	Membership
	User UserSummary
}

type InvitationView struct {
	Invitation
	RoleIDs []string
}

// TenantRepository 是租户仓储端口。
type TenantRepository interface {
	Create(ctx context.Context, tenant Tenant) error
	Update(ctx context.Context, tenant Tenant) error
	FindByID(ctx context.Context, id string) (Tenant, error)
	FindBySlug(ctx context.Context, slug string) (Tenant, error)
	List(ctx context.Context, status string, limit, offset int) ([]Tenant, int64, error)
}

// MembershipRepository 是成员仓储端口。
type MembershipRepository interface {
	Create(ctx context.Context, membership Membership) error
	Update(ctx context.Context, membership Membership) error
	HasActiveMembership(ctx context.Context, userID string) (bool, error)
	FindByTenantUser(ctx context.Context, tenantID, userID string) (Membership, error)
	List(ctx context.Context, tenantID string, limit, offset int) ([]Membership, int64, error)
}

// InvitationRepository 是邀请仓储端口。
type InvitationRepository interface {
	Create(ctx context.Context, invitation Invitation) error
	FindByID(ctx context.Context, id string) (Invitation, error)
	FindPendingByTokenHash(ctx context.Context, tokenHash string, now time.Time) (Invitation, error)
	FindPendingByTenantEmail(ctx context.Context, tenantID, email string) (Invitation, error)
	CreateRoleLinks(ctx context.Context, invitationID string, roleIDs []string) error
	RoleIDs(ctx context.Context, invitationID string) ([]string, error)
	Accept(ctx context.Context, invitationID, userID string, now time.Time) error
	Revoke(ctx context.Context, tenantID, invitationID string, now time.Time) error
	List(ctx context.Context, tenantID, status string, limit, offset int) ([]Invitation, int64, error)
}
