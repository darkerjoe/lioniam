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
	"time"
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

// Tenant 是租户。
type Tenant struct {
	ID        string
	Name      string
	Slug      string
	Status    TenantStatus
	Settings  []byte
	CreatedAt time.Time
	UpdatedAt time.Time
	DeletedAt *time.Time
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
