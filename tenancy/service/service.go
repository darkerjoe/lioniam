// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: 租户、成员与邀请用例服务（M2）
// +----------------------------------------------------------------------
package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/mail"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	auditdomain "github.com/darkerjoe/lioniam/audit/domain"
	"github.com/darkerjoe/lioniam/platform/clock"
	"github.com/darkerjoe/lioniam/platform/crypto"
	"github.com/darkerjoe/lioniam/platform/ids"
	"github.com/darkerjoe/lioniam/platform/security"
	"github.com/darkerjoe/lioniam/tenancy/domain"
)

// TxManager 是事务边界接口。
type TxManager interface {
	WithTx(ctx context.Context, fn func(context.Context) error) error
}

// Outbox 是事务性 Outbox 写入接口。
type Outbox interface {
	Enqueue(ctx context.Context, event auditdomain.OutboxEvent) error
}

// UserDirectory 用于在发出邀请前检查邮箱是否已是用户，以及成员列表/添加时查询用户摘要。
type UserDirectory interface {
	ExistsByEmail(ctx context.Context, email string) (bool, error)
	FindByID(ctx context.Context, id string) (domain.UserSummary, error)
	FindByEmail(ctx context.Context, email string) (domain.UserSummary, error)
}

// RoleService 是租户系统角色与邀请角色绑定端口。
type RoleService interface {
	ProvisionTenant(ctx context.Context, tenantID string, now time.Time) error
	ValidateTenantRoles(ctx context.Context, tenantID string, roleIDs []string) error
	BindInvitationRoles(ctx context.Context, invitationID, tenantID, userID, grantedBy string, now time.Time) error
	AssignMemberRole(ctx context.Context, tenantID, userID, grantedBy string, now time.Time) error
	AssignRoles(ctx context.Context, tenantID, userID string, roleIDs []string, grantedBy string) error
	SetMemberRoles(ctx context.Context, tenantID, userID string, roleIDs []string, grantedBy string, now time.Time) error
}

type AuditWriter interface {
	Record(ctx context.Context, event auditdomain.AuditEvent) error
}

// Options 是租户服务依赖。
type Options struct {
	Tenants     domain.TenantRepository
	Memberships domain.MembershipRepository
	Invitations domain.InvitationRepository
	Users       UserDirectory
	Roles       RoleService
	Audit       AuditWriter
	Tx          TxManager
	Outbox      Outbox
	Throttle    security.Throttle
	EmailCipher *crypto.EmailCipher
	Clock       clock.Clock

	AuthUIBaseURL         string
	InvitationTTL         time.Duration
	InvitationMaxAttempts int
	InvitationWindow      time.Duration
}

// Service 编排租户创建与邀请用例。
type Service struct {
	opts Options
}

// New 创建租户服务。
func New(opts Options) (*Service, error) {
	if opts.Tenants == nil || opts.Memberships == nil || opts.Invitations == nil {
		return nil, fmt.Errorf("tenancy service: repositories are required")
	}
	if opts.Tx == nil || opts.Outbox == nil {
		return nil, fmt.Errorf("tenancy service: transaction manager and outbox are required")
	}
	if opts.Clock == nil {
		opts.Clock = clock.System{}
	}
	if opts.InvitationTTL <= 0 {
		opts.InvitationTTL = 7 * 24 * time.Hour
	}
	if opts.InvitationMaxAttempts <= 0 {
		opts.InvitationMaxAttempts = 20
	}
	if opts.InvitationWindow <= 0 {
		opts.InvitationWindow = 15 * time.Minute
	}
	if strings.TrimSpace(opts.AuthUIBaseURL) == "" {
		return nil, fmt.Errorf("tenancy service: AuthUIBaseURL is required")
	}
	return &Service{opts: opts}, nil
}

// CreateTenantInput 是创建租户输入。
type CreateTenantInput struct {
	Name        string
	Slug        string
	Settings    []byte
	ActorUserID string
}

// CreateTenant 创建租户。
func (s *Service) CreateTenant(ctx context.Context, input CreateTenantInput) (domain.Tenant, error) {
	name := strings.TrimSpace(input.Name)
	slug := strings.ToLower(strings.TrimSpace(input.Slug))
	if name == "" || utf8.RuneCountInString(name) > 100 {
		return domain.Tenant{}, fmt.Errorf("tenant name must be 1-100 characters")
	}
	if slug == "" || len(slug) > 64 {
		return domain.Tenant{}, fmt.Errorf("tenant slug must be 1-64 characters")
	}
	id, err := ids.New()
	if err != nil {
		return domain.Tenant{}, err
	}
	settings := input.Settings
	if len(settings) == 0 {
		settings = []byte(`{}`)
	}
	var parsedSettings map[string]any
	if err := json.Unmarshal(settings, &parsedSettings); err != nil {
		return domain.Tenant{}, fmt.Errorf("tenant settings must be a JSON object")
	}
	now := s.now()
	tenant := domain.Tenant{
		ID: id, Name: name, Slug: slug, Status: domain.TenantActive,
		Settings: settings, CreatedAt: now, UpdatedAt: now,
	}
	if err := s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
		if err := s.opts.Tenants.Create(txCtx, tenant); err != nil {
			return err
		}
		if s.opts.Roles != nil {
			if err := s.opts.Roles.ProvisionTenant(txCtx, tenant.ID, now); err != nil {
				return err
			}
		}
		return s.recordAudit(txCtx, auditdomain.AuditEvent{
			TenantID: tenant.ID, ActorType: actorTypeFor(input.ActorUserID), ActorID: input.ActorUserID,
			Action: "tenant.created", TargetType: "tenant", TargetID: tenant.ID, Result: "success",
		})
	}); err != nil {
		return domain.Tenant{}, err
	}
	return tenant, nil
}

// InviteInput 是邀请输入。
type InviteInput struct {
	TenantID        string
	Email           string
	InvitedByUserID string
	RoleIDs         []string
	ExpiresIn       time.Duration
}

// InviteResult 是邀请结果；Token 仅用于生成邮件/开发期人工转发。
type InviteResult struct {
	InvitationID string
	Token        string
	ExpiresAt    time.Time
}

// Invite 创建一次性租户邀请并写入 Outbox 邮件。
func (s *Service) Invite(ctx context.Context, input InviteInput) (InviteResult, error) {
	email, err := normalizeEmail(input.Email)
	if err != nil {
		return InviteResult{}, err
	}
	now := s.now()
	throttleKeys := inviteThrottleKeys(email, input.InvitedByUserID)
	if err := s.checkInviteThrottle(ctx, throttleKeys, now); err != nil {
		return InviteResult{}, err
	}
	tenant, err := s.opts.Tenants.FindByID(ctx, input.TenantID)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return InviteResult{}, fmt.Errorf("tenant not found")
		}
		return InviteResult{}, err
	}
	if tenant.Status != domain.TenantActive {
		return InviteResult{}, fmt.Errorf("tenant is not active")
	}
	if s.opts.Users != nil {
		exists, err := s.opts.Users.ExistsByEmail(ctx, email)
		if err != nil {
			return InviteResult{}, err
		}
		if exists {
			return InviteResult{}, fmt.Errorf("email is already registered")
		}
	}
	if _, err := s.opts.Invitations.FindPendingByTenantEmail(ctx, tenant.ID, email); err == nil {
		return InviteResult{}, fmt.Errorf("an active invitation already exists for this email")
	} else if !errors.Is(err, domain.ErrNotFound) {
		return InviteResult{}, err
	}
	if len(input.RoleIDs) > 0 {
		if s.opts.Roles == nil {
			return InviteResult{}, fmt.Errorf("role service is unavailable")
		}
		if err := s.opts.Roles.ValidateTenantRoles(ctx, tenant.ID, input.RoleIDs); err != nil {
			return InviteResult{}, err
		}
	}
	rawToken, err := crypto.RandomToken()
	if err != nil {
		return InviteResult{}, err
	}
	id, err := ids.New()
	if err != nil {
		return InviteResult{}, err
	}
	ttl := s.opts.InvitationTTL
	if input.ExpiresIn > 0 {
		if input.ExpiresIn < time.Minute {
			return InviteResult{}, fmt.Errorf("invitation expiry must be at least 60 seconds")
		}
		ttl = input.ExpiresIn
	}
	invitation := domain.Invitation{
		ID: id, TenantID: tenant.ID, Email: email, TokenHash: crypto.HashToken(rawToken),
		Status: domain.InvitationPending, InvitedByUserID: input.InvitedByUserID,
		ExpiresAt: now.Add(ttl), CreatedAt: now,
	}
	if err := s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
		if err := s.opts.Invitations.Create(txCtx, invitation); err != nil {
			return err
		}
		if len(input.RoleIDs) > 0 {
			if err := s.opts.Invitations.CreateRoleLinks(txCtx, invitation.ID, input.RoleIDs); err != nil {
				return err
			}
		}
		link := strings.TrimRight(s.opts.AuthUIBaseURL, "/") + "/activate?token=" + url.QueryEscape(rawToken)
		eventID, err := ids.New()
		if err != nil {
			return err
		}
		emailText := fmt.Sprintf("你已被邀请加入租户「%s」。请在 %s 内打开链接设置密码：%s", tenant.Name, ttl, link)
		payloadValue := auditdomain.EmailSendPayload{To: []string{email}, Subject: "邀请你加入 LionIAM"}
		if s.opts.EmailCipher != nil {
			sealed, err := s.opts.EmailCipher.SealString(emailText)
			if err != nil {
				return err
			}
			payloadValue.TextCiphertext = sealed
		} else {
			payloadValue.Text = emailText
		}
		payload, err := json.Marshal(payloadValue)
		if err != nil {
			return err
		}
		if err := s.opts.Outbox.Enqueue(txCtx, auditdomain.OutboxEvent{
			ID: eventID, EventType: auditdomain.EventEmailSend,
			AggregateType: "invitation", AggregateID: invitation.ID,
			Payload: payload, AvailableAt: s.now(),
		}); err != nil {
			return err
		}
		if err := s.recordAudit(txCtx, auditdomain.AuditEvent{
			TenantID: tenant.ID, ActorType: actorTypeFor(input.InvitedByUserID), ActorID: input.InvitedByUserID,
			Action: "invitation.created", TargetType: "invitation", TargetID: invitation.ID, Result: "success",
			Metadata: auditMetadata(map[string]any{"email": email, "role_ids": input.RoleIDs}),
		}); err != nil {
			return err
		}
		return s.recordInviteThrottle(txCtx, throttleKeys, now)
	}); err != nil {
		return InviteResult{}, err
	}
	return InviteResult{InvitationID: invitation.ID, Token: rawToken, ExpiresAt: invitation.ExpiresAt}, nil
}

// JoinTenant 为已激活用户创建成员关系；已存在时保持幂等。
func (s *Service) JoinTenant(ctx context.Context, tenantID, userID string, now time.Time) error {
	if strings.TrimSpace(tenantID) == "" || strings.TrimSpace(userID) == "" {
		return fmt.Errorf("tenant and user are required")
	}
	return s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
		tenant, err := s.opts.Tenants.FindByID(txCtx, tenantID)
		if err != nil {
			if errors.Is(err, domain.ErrNotFound) {
				return fmt.Errorf("tenant not found")
			}
			return err
		}
		if tenant.Status != domain.TenantActive {
			return fmt.Errorf("tenant is not active")
		}
		if _, err := s.opts.Memberships.FindByTenantUser(txCtx, tenantID, userID); err == nil {
			return nil
		} else if !errors.Is(err, domain.ErrNotFound) {
			return err
		}
		hasHome, err := s.opts.Memberships.HasActiveMembership(txCtx, userID)
		if err != nil {
			return err
		}
		membershipID, err := ids.New()
		if err != nil {
			return err
		}
		if err := s.opts.Memberships.Create(txCtx, domain.Membership{
			ID: membershipID, TenantID: tenantID, UserID: userID,
			Status: domain.MembershipActive, IsHome: !hasHome, JoinedAt: &now,
			CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			return err
		}
		if s.opts.Roles != nil {
			if err := s.opts.Roles.AssignMemberRole(txCtx, tenantID, userID, "", now); err != nil {
				return err
			}
		}
		return nil
	})
}

// FindPendingByTokenHash 查询待接受邀请。
func (s *Service) FindPendingByTokenHash(ctx context.Context, tokenHash string, now time.Time) (domain.Invitation, error) {
	return s.opts.Invitations.FindPendingByTokenHash(ctx, tokenHash, now)
}

// AcceptInvitation 消费邀请并创建成员关系。
// 邀请中携带的角色（invitation_roles）在角色/绑定管理接入后一并落地；当前只创建成员关系。
func (s *Service) AcceptInvitation(ctx context.Context, invitation domain.Invitation, userID string, now time.Time) error {
	if invitation.ID == "" {
		return domain.ErrNotFound
	}
	return s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
		if err := s.opts.Invitations.Accept(txCtx, invitation.ID, userID, now); err != nil {
			return err
		}
		hasHome, err := s.opts.Memberships.HasActiveMembership(txCtx, userID)
		if err != nil {
			return err
		}
		membershipID, err := ids.New()
		if err != nil {
			return err
		}
		if err := s.opts.Memberships.Create(txCtx, domain.Membership{
			ID: membershipID, TenantID: invitation.TenantID, UserID: userID,
			Status: domain.MembershipActive, IsHome: !hasHome, JoinedAt: &now,
			CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			return err
		}
		if s.opts.Roles != nil {
			if err := s.opts.Roles.BindInvitationRoles(txCtx, invitation.ID, invitation.TenantID, userID, invitation.InvitedByUserID, now); err != nil {
				return err
			}
		}
		return nil
	})
}

func inviteThrottleKeys(email, actor string) []string {
	sum := sha256.Sum256([]byte(email))
	keys := []string{"invite:email:" + hex.EncodeToString(sum[:])}
	if strings.TrimSpace(actor) != "" {
		keys = append(keys, "invite:actor:"+actor)
	}
	return keys
}

func (s *Service) checkInviteThrottle(ctx context.Context, keys []string, now time.Time) error {
	if s.opts.Throttle == nil {
		return nil
	}
	for _, key := range keys {
		blocked, err := s.opts.Throttle.Blocked(ctx, key, now)
		if err != nil {
			return err
		}
		if blocked {
			return fmt.Errorf("too many invitation attempts")
		}
	}
	return nil
}

func (s *Service) recordInviteThrottle(ctx context.Context, keys []string, now time.Time) error {
	if s.opts.Throttle == nil {
		return nil
	}
	for _, key := range keys {
		if _, err := s.opts.Throttle.RecordFailure(ctx, key, now, s.opts.InvitationWindow, s.opts.InvitationMaxAttempts); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) now() time.Time {
	return s.opts.Clock.Now().UTC()
}

func normalizeEmail(raw string) (string, error) {
	value := strings.ToLower(strings.TrimSpace(raw))
	if value == "" || strings.ContainsAny(value, "\r\n") {
		return "", fmt.Errorf("invalid email")
	}
	address, err := mail.ParseAddress(value)
	if err != nil || address.Address != value || !strings.Contains(value, "@") {
		return "", fmt.Errorf("invalid email")
	}
	return value, nil
}
