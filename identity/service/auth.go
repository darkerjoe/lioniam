// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: 身份认证用例服务（M2）
// +----------------------------------------------------------------------
package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	auditdomain "github.com/darkerjoe/lioniam/audit/domain"
	"github.com/darkerjoe/lioniam/identity/domain"
	"github.com/darkerjoe/lioniam/platform/clock"
	"github.com/darkerjoe/lioniam/platform/crypto"
	"github.com/darkerjoe/lioniam/platform/ids"
	"github.com/darkerjoe/lioniam/platform/security"
	tenancydomain "github.com/darkerjoe/lioniam/tenancy/domain"
)

var errSelfReview = errors.New("self-review is not allowed")

// TxManager 是事务边界接口。
type TxManager interface {
	WithTx(ctx context.Context, fn func(context.Context) error) error
}

// Outbox 是事务性 Outbox 写入接口。
type Outbox interface {
	Enqueue(ctx context.Context, event auditdomain.OutboxEvent) error
}

// AuditWriter 是追加写审计事件端口。
type AuditWriter interface {
	Record(ctx context.Context, event auditdomain.AuditEvent) error
}

// InvitationService 是邀请接受端口；实现位于 tenancy 上下文。
type InvitationService interface {
	FindPendingByTokenHash(ctx context.Context, tokenHash string, now time.Time) (tenancydomain.Invitation, error)
	AcceptInvitation(ctx context.Context, invitation tenancydomain.Invitation, userID string, now time.Time) error
}

// MembershipService 是租户成员创建端口；实现位于 tenancy 上下文。
type MembershipService interface {
	JoinTenant(ctx context.Context, tenantID, userID string, now time.Time) error
}

type RefreshTokenRevoker interface {
	RevokeByUserID(ctx context.Context, userID, reason string, now time.Time) error
}

type RoleAssignmentService interface {
	AssignRoles(ctx context.Context, tenantID, userID string, roleIDs []string, grantedBy string) error
}

// Options 是认证服务依赖。
type Options struct {
	Users         domain.UserRepository
	Credentials   domain.CredentialRepository
	Sessions      domain.SessionRepository
	Tokens        domain.TokenRepository
	Registrations domain.RegistrationRepository
	Tx            TxManager
	Outbox        Outbox
	Audit         AuditWriter
	Invitations   InvitationService
	Memberships   MembershipService
	RefreshTokens RefreshTokenRevoker
	Roles         RoleAssignmentService
	Throttle      security.Throttle
	EmailCipher   *crypto.EmailCipher
	Clock         clock.Clock

	AuthUIBaseURL        string
	EmailVerificationTTL time.Duration
	ActivationTTL        time.Duration
	PasswordResetTTL     time.Duration
	SessionIdleTTL       time.Duration
	SessionAbsoluteTTL   time.Duration
	LoginMaxFailures     int
	LoginWindow          time.Duration
	RegisterMaxAttempts  int
	RegisterWindow       time.Duration
	ResetMaxAttempts     int
	ResetWindow          time.Duration
}

// AuthService 编排注册、登录、会话与密码重置用例。
type AuthService struct {
	opts Options
}

// New 创建认证服务。
func New(opts Options) (*AuthService, error) {
	if opts.Users == nil || opts.Credentials == nil || opts.Sessions == nil || opts.Tokens == nil || opts.Registrations == nil {
		return nil, fmt.Errorf("identity service: repositories are required")
	}
	if opts.Tx == nil || opts.Outbox == nil {
		return nil, fmt.Errorf("identity service: transaction manager and outbox are required")
	}
	if opts.Clock == nil {
		opts.Clock = clock.System{}
	}
	if opts.EmailVerificationTTL <= 0 {
		opts.EmailVerificationTTL = 24 * time.Hour
	}
	if opts.ActivationTTL <= 0 {
		opts.ActivationTTL = 24 * time.Hour
	}
	if opts.PasswordResetTTL <= 0 {
		opts.PasswordResetTTL = 30 * time.Minute
	}
	if opts.SessionIdleTTL <= 0 {
		opts.SessionIdleTTL = 30 * time.Minute
	}
	if opts.SessionAbsoluteTTL <= 0 {
		opts.SessionAbsoluteTTL = 12 * time.Hour
	}
	if opts.LoginMaxFailures <= 0 {
		opts.LoginMaxFailures = 5
	}
	if opts.LoginWindow <= 0 {
		opts.LoginWindow = 15 * time.Minute
	}
	if opts.RegisterMaxAttempts <= 0 {
		opts.RegisterMaxAttempts = 5
	}
	if opts.RegisterWindow <= 0 {
		opts.RegisterWindow = 15 * time.Minute
	}
	if opts.ResetMaxAttempts <= 0 {
		opts.ResetMaxAttempts = 5
	}
	if opts.ResetWindow <= 0 {
		opts.ResetWindow = 15 * time.Minute
	}
	if strings.TrimSpace(opts.AuthUIBaseURL) == "" {
		return nil, fmt.Errorf("identity service: AuthUIBaseURL is required")
	}
	return &AuthService{opts: opts}, nil
}

// BootstrapActiveUser 创建已激活用户与密码凭据，仅供运维 CLI/引导使用，不暴露 HTTP。
func (s *AuthService) BootstrapActiveUser(ctx context.Context, email, displayName, password string) (domain.User, error) {
	normalized, err := normalizeEmail(email)
	if err != nil {
		return domain.User{}, err
	}
	displayName = strings.TrimSpace(displayName)
	if displayName == "" {
		displayName = displayNameFromEmail(normalized)
	}
	if count := utf8.RuneCountInString(displayName); count < 1 || count > 100 {
		return domain.User{}, domain.ErrBadRequest("display name must be 1-100 characters")
	}
	if err := crypto.ValidatePassword(password); err != nil {
		return domain.User{}, domain.ErrBadRequest(err.Error())
	}
	if _, err := s.opts.Users.FindByEmail(ctx, normalized); err == nil {
		return domain.User{}, domain.ErrEmailConflict()
	} else if !errors.Is(err, domain.ErrNotFound) {
		return domain.User{}, domain.ErrInternal(err)
	}
	now := s.now()
	userID, err := ids.New()
	if err != nil {
		return domain.User{}, domain.ErrInternal(err)
	}
	credentialID, err := ids.New()
	if err != nil {
		return domain.User{}, domain.ErrInternal(err)
	}
	passwordHash, err := crypto.HashPassword(password)
	if err != nil {
		return domain.User{}, domain.ErrInternal(err)
	}
	user, err := domain.NewUser(domain.NewUserParams{
		ID: userID, Email: normalized, EmailVerifiedAt: &now, DisplayName: displayName,
		Status: domain.UserActive, CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		return domain.User{}, domain.ErrBadRequest(err.Error())
	}
	user = user.RecordCreated(now)
	if err := s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
		if err := s.opts.Users.Create(txCtx, user); err != nil {
			return err
		}
		if err := s.enqueueUserEvents(txCtx, user, "system"); err != nil {
			return err
		}
		if err := s.opts.Credentials.Upsert(txCtx, domain.Credential{
			ID: credentialID, UserID: userID, Type: "password", SecretHash: passwordHash,
			Status: "active", CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			return err
		}
		return s.recordAudit(txCtx, auditdomain.AuditEvent{
			ActorType: "system", Action: "user.bootstrapped",
			TargetType: "user", TargetID: userID, Result: "success",
		})
	}); err != nil {
		return domain.User{}, err
	}
	return user, nil
}

// RegisterInput 是注册申请输入。
type RegisterInput struct {
	Email             string
	DisplayName       string
	RequestedTenantID string
	SourceAppID       string
	IP                string
}

// RegisterResult 是注册申请结果。
type RegisterResult struct {
	RequestID string
	Status    domain.RegistrationStatus
}

// Register 创建待邮箱验证的注册申请。
func (s *AuthService) Register(ctx context.Context, input RegisterInput) (RegisterResult, error) {
	email, err := normalizeEmail(input.Email)
	if err != nil {
		return RegisterResult{}, err
	}
	displayName := strings.TrimSpace(input.DisplayName)
	if count := utf8.RuneCountInString(displayName); count < 1 || count > 100 {
		return RegisterResult{}, domain.ErrBadRequest("display name must be 1-100 characters")
	}
	now := s.now()
	throttleKeys := emailThrottleKeys("register", email, input.IP)
	if err := s.checkThrottle(ctx, throttleKeys, now); err != nil {
		return RegisterResult{}, err
	}

	if _, err := s.opts.Users.FindByEmail(ctx, email); err == nil {
		if rateErr := s.recordThrottle(ctx, throttleKeys, now, s.opts.RegisterWindow, s.opts.RegisterMaxAttempts); rateErr != nil {
			return RegisterResult{}, rateErr
		}
		return RegisterResult{}, domain.ErrEmailConflict()
	} else if !errors.Is(err, domain.ErrNotFound) {
		return RegisterResult{}, domain.ErrInternal(err)
	}
	if _, err := s.opts.Registrations.FindLatestOpenByEmail(ctx, email); err == nil {
		if rateErr := s.recordThrottle(ctx, throttleKeys, now, s.opts.RegisterWindow, s.opts.RegisterMaxAttempts); rateErr != nil {
			return RegisterResult{}, rateErr
		}
		return RegisterResult{}, domain.ErrEmailConflict()
	} else if !errors.Is(err, domain.ErrNotFound) {
		return RegisterResult{}, domain.ErrInternal(err)
	}

	requestID, err := ids.New()
	if err != nil {
		return RegisterResult{}, domain.ErrInternal(err)
	}
	token, tokenHash, err := newToken()
	if err != nil {
		return RegisterResult{}, domain.ErrInternal(err)
	}
	request := domain.RegistrationRequest{
		ID: requestID, Email: email, DisplayName: displayName,
		RequestedTenantID: input.RequestedTenantID, SourceAppID: input.SourceAppID,
		Status: domain.RegistrationPendingEmailVerification, CreatedAt: now, UpdatedAt: now,
	}
	verification := domain.OneTimeToken{
		Purpose:     domain.TokenEmailVerification,
		TokenHash:   tokenHash,
		SubjectType: domain.SubjectRegistrationRequest,
		SubjectID:   requestID,
		CreatedAt:   now,
		ExpiresAt:   now.Add(s.opts.EmailVerificationTTL),
	}
	verification.ID, err = ids.New()
	if err != nil {
		return RegisterResult{}, domain.ErrInternal(err)
	}
	link := s.link("/verify-email", token)
	err = s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
		if err := s.opts.Registrations.Create(txCtx, request); err != nil {
			return err
		}
		if err := s.opts.Tokens.Create(txCtx, verification); err != nil {
			return err
		}
		if err := s.enqueueEmail(txCtx, request.Email, "验证你的 LionIAM 邮箱",
			fmt.Sprintf("请在 %s 内打开链接完成邮箱验证：%s", s.opts.EmailVerificationTTL, link),
			requestID); err != nil {
			return err
		}
		if err := s.recordAudit(txCtx, auditdomain.AuditEvent{
			ActorType: "anonymous", Action: "registration.submitted",
			TargetType: "user_registration_request", TargetID: requestID, Result: "success",
		}); err != nil {
			return err
		}
		return s.recordThrottle(txCtx, throttleKeys, now, s.opts.RegisterWindow, s.opts.RegisterMaxAttempts)
	})
	if err != nil {
		return RegisterResult{}, domain.ErrInternal(err)
	}
	return RegisterResult{RequestID: requestID, Status: request.Status}, nil
}

// VerifyResult 是邮箱验证结果。
type VerifyResult struct {
	RequestID string
	Status    domain.RegistrationStatus
}

// VerifyEmail 验证注册邮箱。
func (s *AuthService) VerifyEmail(ctx context.Context, rawToken string) (VerifyResult, error) {
	tokenHash := crypto.HashToken(rawToken)
	now := s.now()
	var result VerifyResult
	err := s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
		token, err := s.opts.Tokens.Consume(txCtx, tokenHash, domain.TokenEmailVerification, now)
		if err != nil {
			if errors.Is(err, domain.ErrNotFound) {
				return domain.ErrTokenInvalid()
			}
			return err
		}
		request, err := s.opts.Registrations.FindByID(txCtx, token.SubjectID)
		if err != nil {
			if errors.Is(err, domain.ErrNotFound) {
				return domain.ErrTokenInvalid()
			}
			return err
		}
		if request.Status != domain.RegistrationPendingEmailVerification {
			return domain.ErrTokenInvalid()
		}
		request.Status = domain.RegistrationPendingReview
		request.EmailVerifiedAt = &now
		request.UpdatedAt = now
		if err := s.opts.Registrations.Update(txCtx, request); err != nil {
			return err
		}
		if err := s.recordAudit(txCtx, auditdomain.AuditEvent{
			ActorType: "anonymous", Action: "registration.email_verified",
			TargetType: "user_registration_request", TargetID: request.ID, Result: "success",
		}); err != nil {
			return err
		}
		result = VerifyResult{RequestID: request.ID, Status: request.Status}
		return nil
	})
	if err != nil {
		var appErr *domain.Error
		if errors.As(err, &appErr) {
			return VerifyResult{}, appErr
		}
		return VerifyResult{}, domain.ErrInternal(err)
	}
	return result, nil
}

// ApproveRegistrationInput 是审核通过输入。
type ApproveRegistrationInput struct {
	RequestID      string
	ReviewerUserID string
	TenantID       string
	RoleIDs        []string
	Note           string
}

// ApproveRegistrationResult 是审核通过结果；ActivationToken 仅供受信运维/测试使用，不通过 HTTP 返回。
type ApproveRegistrationResult struct {
	RequestID       string
	UserID          string
	ActivationToken string
}

// ApproveRegistration 审核通过注册申请并发送激活邮件。
// 说明：租户成员/角色绑定由后续多租户接入流程补齐；本用例先完成平台账号激活闭环。
func (s *AuthService) ApproveRegistration(ctx context.Context, input ApproveRegistrationInput) (ApproveRegistrationResult, error) {
	now := s.now()
	var result ApproveRegistrationResult
	err := s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
		request, err := s.opts.Registrations.FindByID(txCtx, input.RequestID)
		if err != nil {
			if errors.Is(err, domain.ErrNotFound) {
				return domain.ErrBadRequest("registration request not found")
			}
			return err
		}
		if request.Status != domain.RegistrationPendingReview {
			return domain.NewError(45001, 409, "registration request has already been processed")
		}
		if err := s.ensureNotSelfReview(txCtx, request.Email, input.ReviewerUserID); err != nil {
			if errors.Is(err, errSelfReview) {
				if auditErr := s.recordAudit(ctx, auditdomain.AuditEvent{
					TenantID: request.RequestedTenantID, ActorType: "user", ActorID: input.ReviewerUserID,
					Action: "registration.approval_denied", TargetType: "user_registration_request", TargetID: request.ID,
					Result: "denied", Reason: "self_review",
				}); auditErr != nil {
					return domain.ErrInternal(auditErr)
				}
				return domain.ErrForbidden("self-review is not allowed")
			}
			return err
		}
		user, err := s.opts.Users.FindByEmail(txCtx, request.Email)
		if err != nil {
			if !errors.Is(err, domain.ErrNotFound) {
				return err
			}
			userID, idErr := ids.New()
			if idErr != nil {
				return idErr
			}
			user, err = domain.NewUser(domain.NewUserParams{
				ID: userID, Email: request.Email, EmailVerifiedAt: request.EmailVerifiedAt,
				DisplayName: request.DisplayName, Status: domain.UserPending, CreatedAt: now, UpdatedAt: now,
			})
			if err != nil {
				return err
			}
			user = user.RecordCreated(now)
			if err := s.opts.Users.Create(txCtx, user); err != nil {
				return err
			}
			if err := s.enqueueUserEvents(txCtx, user, input.ReviewerUserID); err != nil {
				return err
			}
		} else if user.Status() != domain.UserPending {
			return domain.NewError(41005, 409, "email is already registered")
		}
		tenantID := strings.TrimSpace(input.TenantID)
		if tenantID == "" {
			tenantID = request.RequestedTenantID
		}
		if tenantID != "" {
			if s.opts.Memberships == nil {
				return domain.ErrInternal(errors.New("membership service unavailable"))
			}
			if err := s.opts.Memberships.JoinTenant(txCtx, tenantID, user.ID(), now); err != nil {
				return err
			}
			if len(input.RoleIDs) > 0 {
				if s.opts.Roles == nil {
					return domain.ErrInternal(errors.New("role assignment service unavailable"))
				}
				if err := s.opts.Roles.AssignRoles(txCtx, tenantID, user.ID(), input.RoleIDs, input.ReviewerUserID); err != nil {
					return err
				}
			}
		} else if len(input.RoleIDs) > 0 {
			return domain.ErrBadRequest("role_ids require tenant_id")
		}
		activationID, idErr := ids.New()
		if idErr != nil {
			return idErr
		}
		token, tokenHash, tokenErr := newToken()
		if tokenErr != nil {
			return tokenErr
		}
		metadata, _ := json.Marshal(map[string]string{"registration_request_id": request.ID})
		activation := domain.OneTimeToken{
			ID: activationID, Purpose: domain.TokenRegistrationActivation, TokenHash: tokenHash,
			SubjectType: domain.SubjectUser, SubjectID: user.ID(), CreatedByUserID: input.ReviewerUserID,
			CreatedAt: now, ExpiresAt: now.Add(s.opts.ActivationTTL), Metadata: metadata,
		}
		if err := s.opts.Tokens.Create(txCtx, activation); err != nil {
			return err
		}
		request.Status = domain.RegistrationApprovedPendingActivation
		request.ReviewedByUserID = input.ReviewerUserID
		request.ReviewedAt = &now
		request.CreatedUserID = user.ID()
		request.UpdatedAt = now
		if err := s.opts.Registrations.Update(txCtx, request); err != nil {
			return err
		}
		link := s.link("/activate", token)
		if err := s.enqueueEmail(txCtx, request.Email, "激活你的 LionIAM 账号",
			fmt.Sprintf("请在 %s 内打开链接设置密码并激活账号：%s", s.opts.ActivationTTL, link), request.ID); err != nil {
			return err
		}
		if err := s.recordAudit(txCtx, auditdomain.AuditEvent{
			TenantID: request.RequestedTenantID, ActorType: "user", ActorID: input.ReviewerUserID,
			Action: "registration.approved", TargetType: "user_registration_request", TargetID: request.ID,
			Result: "success",
		}); err != nil {
			return err
		}
		result = ApproveRegistrationResult{RequestID: request.ID, UserID: user.ID(), ActivationToken: token}
		return nil
	})
	if err != nil {
		return ApproveRegistrationResult{}, err
	}
	return result, nil
}

// RejectRegistration 拒绝注册申请。
func (s *AuthService) RejectRegistration(ctx context.Context, requestID, reviewerUserID, reason string) error {
	now := s.now()
	return s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
		request, err := s.opts.Registrations.FindByID(txCtx, requestID)
		if err != nil {
			if errors.Is(err, domain.ErrNotFound) {
				return domain.ErrBadRequest("registration request not found")
			}
			return err
		}
		if request.Status != domain.RegistrationPendingReview {
			return domain.NewError(45001, 409, "registration request has already been processed")
		}
		if err := s.ensureNotSelfReview(txCtx, request.Email, reviewerUserID); err != nil {
			if errors.Is(err, errSelfReview) {
				if auditErr := s.recordAudit(ctx, auditdomain.AuditEvent{
					TenantID: request.RequestedTenantID, ActorType: "user", ActorID: reviewerUserID,
					Action: "registration.rejection_denied", TargetType: "user_registration_request", TargetID: request.ID,
					Result: "denied", Reason: "self_review",
				}); auditErr != nil {
					return domain.ErrInternal(auditErr)
				}
				return domain.ErrForbidden("self-review is not allowed")
			}
			return err
		}
		request.Status = domain.RegistrationRejected
		request.ReviewedByUserID = reviewerUserID
		request.ReviewedAt = &now
		request.RejectReason = strings.TrimSpace(reason)
		request.UpdatedAt = now
		if err := s.opts.Registrations.Update(txCtx, request); err != nil {
			return err
		}
		return s.recordAudit(txCtx, auditdomain.AuditEvent{
			TenantID: request.RequestedTenantID, ActorType: "user", ActorID: reviewerUserID,
			Action: "registration.rejected", TargetType: "user_registration_request", TargetID: request.ID,
			Result: "success", Reason: request.RejectReason,
		})
	})
}

// ensureNotSelfReview 禁止审核人审核与自己邮箱相同的注册申请。
func (s *AuthService) ensureNotSelfReview(ctx context.Context, applicantEmail, reviewerUserID string) error {
	if reviewerUserID == "" {
		return nil
	}
	reviewer, err := s.opts.Users.FindByID(ctx, reviewerUserID)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return nil
		}
		return err
	}
	if strings.EqualFold(reviewer.Email(), applicantEmail) {
		return errSelfReview
	}
	return nil
}

// Activate 使用激活令牌设置密码并激活账号。
func (s *AuthService) Activate(ctx context.Context, rawToken, password string) error {
	if err := crypto.ValidatePassword(password); err != nil {
		return domain.ErrBadRequest(err.Error())
	}
	now := s.now()
	tokenHash := crypto.HashToken(rawToken)
	return s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
		token, err := s.opts.Tokens.Consume(txCtx, tokenHash, domain.TokenRegistrationActivation, now)
		if err != nil {
			if errors.Is(err, domain.ErrNotFound) {
				if s.opts.Invitations != nil {
					return s.activateInvitation(txCtx, tokenHash, password, now)
				}
				return domain.ErrTokenInvalid()
			}
			return err
		}
		user, err := s.opts.Users.FindByID(txCtx, token.SubjectID)
		if err != nil {
			if errors.Is(err, domain.ErrNotFound) {
				return domain.ErrTokenInvalid()
			}
			return err
		}
		if user.Status() != domain.UserPending {
			return domain.ErrTokenInvalid()
		}
		passwordHash, err := crypto.HashPassword(password)
		if err != nil {
			return err
		}
		credentialID, idErr := ids.New()
		if idErr != nil {
			return idErr
		}
		credential := domain.Credential{
			ID: credentialID, UserID: user.ID(), Type: "password", SecretHash: passwordHash,
			Status: "active", CreatedAt: now, UpdatedAt: now,
		}
		if err := s.opts.Credentials.Upsert(txCtx, credential); err != nil {
			return err
		}
		user, err = user.Activate(now)
		if err != nil {
			return err
		}
		if err := s.opts.Users.Update(txCtx, user); err != nil {
			return err
		}
		if err := s.enqueueUserEvents(txCtx, user, user.ID()); err != nil {
			return err
		}
		if len(token.Metadata) > 0 {
			var metadata struct {
				RegistrationRequestID string `json:"registration_request_id"`
			}
			if json.Unmarshal(token.Metadata, &metadata) == nil && metadata.RegistrationRequestID != "" {
				if request, findErr := s.opts.Registrations.FindByID(txCtx, metadata.RegistrationRequestID); findErr == nil {
					if request.RequestedTenantID != "" && s.opts.Memberships != nil {
						if err := s.opts.Memberships.JoinTenant(txCtx, request.RequestedTenantID, user.ID(), now); err != nil {
							return err
						}
					}
					request.Status = domain.RegistrationCompleted
					request.UpdatedAt = now
					if err := s.opts.Registrations.Update(txCtx, request); err != nil {
						return err
					}
				}
			}
		}
		if err := s.recordAudit(txCtx, auditdomain.AuditEvent{
			ActorType: "user", ActorID: user.ID(), Action: "account.activated",
			TargetType: "user", TargetID: user.ID(), Result: "success",
		}); err != nil {
			return err
		}
		return nil
	})
}

// activateInvitation 接受租户邀请：创建激活用户、凭据、成员关系。
func (s *AuthService) activateInvitation(ctx context.Context, tokenHash, password string, now time.Time) error {
	invitation, err := s.opts.Invitations.FindPendingByTokenHash(ctx, tokenHash, now)
	if err != nil {
		if errors.Is(err, tenancydomain.ErrNotFound) {
			return domain.ErrTokenInvalid()
		}
		return err
	}
	if _, err := s.opts.Users.FindByEmail(ctx, invitation.Email); err == nil {
		return domain.ErrEmailConflict()
	} else if !errors.Is(err, domain.ErrNotFound) {
		return err
	}
	userID, err := ids.New()
	if err != nil {
		return err
	}
	passwordHash, err := crypto.HashPassword(password)
	if err != nil {
		return err
	}
	credentialID, err := ids.New()
	if err != nil {
		return err
	}
	user, err := domain.NewUser(domain.NewUserParams{
		ID: userID, Email: invitation.Email, EmailVerifiedAt: &now,
		DisplayName: displayNameFromEmail(invitation.Email), Status: domain.UserActive,
		CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		return err
	}
	user = user.RecordCreated(now)
	if err := s.opts.Users.Create(ctx, user); err != nil {
		return err
	}
	if err := s.enqueueUserEvents(ctx, user, userID); err != nil {
		return err
	}
	if err := s.opts.Credentials.Upsert(ctx, domain.Credential{
		ID: credentialID, UserID: userID, Type: "password", SecretHash: passwordHash,
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		return err
	}
	if err := s.opts.Invitations.AcceptInvitation(ctx, invitation, userID, now); err != nil {
		if errors.Is(err, tenancydomain.ErrNotFound) {
			return domain.ErrTokenInvalid()
		}
		return err
	}
	if err := s.recordAudit(ctx, auditdomain.AuditEvent{
		TenantID: invitation.TenantID, ActorType: "user", ActorID: userID,
		Action: "invitation.accepted", TargetType: "invitation", TargetID: invitation.ID, Result: "success",
	}); err != nil {
		return err
	}
	return nil
}

func displayNameFromEmail(email string) string {
	local := strings.SplitN(email, "@", 2)[0]
	if local == "" {
		return "User"
	}
	if utf8.RuneCountInString(local) > 100 {
		return string([]rune(local)[:100])
	}
	return local
}

// LoginInput 是登录输入。
type LoginInput struct {
	Identifier string
	Password   string
	IP         string
	UserAgent  string
}

// LoginResult 是登录结果。
type LoginResult struct {
	User          domain.User
	SessionToken  string
	RequestID     string
	ApplicationID string
}

// Login 校验密码并建立 IAM 会话。
func (s *AuthService) Login(ctx context.Context, input LoginInput) (LoginResult, error) {
	email, err := normalizeEmail(input.Identifier)
	if err != nil {
		return LoginResult{}, domain.ErrInvalidCredentials()
	}
	now := s.now()
	throttleKeys := emailThrottleKeys("login", email, input.IP)
	if err := s.checkThrottle(ctx, throttleKeys, now); err != nil {
		return LoginResult{}, err
	}
	user, userErr := s.opts.Users.FindByEmail(ctx, email)
	if userErr != nil && !errors.Is(userErr, domain.ErrNotFound) {
		return LoginResult{}, domain.ErrInternal(userErr)
	}
	var credential domain.Credential
	var credentialErr error = domain.ErrNotFound
	if userErr == nil {
		credential, credentialErr = s.opts.Credentials.FindByUserID(ctx, user.ID(), "password")
	}
	passwordHash := crypto.DummyPasswordHash
	if credentialErr == nil && credential.Status == "active" {
		passwordHash = credential.SecretHash
	}
	ok, verifyErr := crypto.VerifyPassword(passwordHash, input.Password)
	if userErr != nil || credentialErr != nil || credential.Status != "active" || verifyErr != nil || !ok {
		if err := s.recordThrottle(ctx, throttleKeys, now, s.opts.LoginWindow, s.opts.LoginMaxFailures); err != nil {
			return LoginResult{}, err
		}
		actorType, actorID := "anonymous", ""
		if userErr == nil {
			actorType, actorID = "user", user.ID()
		}
		if err := s.recordAudit(ctx, auditdomain.AuditEvent{
			ActorType: actorType, ActorID: actorID, ActorIP: input.IP, Action: "login.failed",
			TargetType: "user", Result: "denied", Reason: "invalid_credentials",
		}); err != nil {
			return LoginResult{}, domain.ErrInternal(err)
		}
		return LoginResult{}, domain.ErrInvalidCredentials()
	}
	if user.Status() != domain.UserActive {
		if err := s.recordThrottle(ctx, throttleKeys, now, s.opts.LoginWindow, s.opts.LoginMaxFailures); err != nil {
			return LoginResult{}, err
		}
		if err := s.recordAudit(ctx, auditdomain.AuditEvent{
			ActorType: "user", ActorID: user.ID(), ActorIP: input.IP, Action: "login.failed",
			TargetType: "user", TargetID: user.ID(), Result: "denied", Reason: "user_disabled",
		}); err != nil {
			return LoginResult{}, domain.ErrInternal(err)
		}
		return LoginResult{}, domain.ErrInvalidCredentials()
	}
	if s.opts.Throttle != nil {
		_ = s.opts.Throttle.Reset(ctx, throttleKeys[0])
	}
	sessionToken, tokenHash, err := newToken()
	if err != nil {
		return LoginResult{}, domain.ErrInternal(err)
	}
	sessionID, err := ids.New()
	if err != nil {
		return LoginResult{}, domain.ErrInternal(err)
	}
	session := domain.Session{
		ID: sessionID, TokenHash: tokenHash, UserID: user.ID(),
		AuthenticatedAt: now, CreatedAt: now, LastSeenAt: now,
		IdleExpiresAt: now.Add(s.opts.SessionIdleTTL), AbsoluteExpiresAt: now.Add(s.opts.SessionAbsoluteTTL),
		IP: truncate(input.IP, 64), UserAgent: truncate(input.UserAgent, 512),
	}
	err = s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
		if err := s.opts.Sessions.Create(txCtx, session); err != nil {
			return err
		}
		if err := s.opts.Users.UpdateLastLogin(txCtx, user.ID(), now); err != nil {
			return err
		}
		return s.recordAudit(txCtx, auditdomain.AuditEvent{
			ActorType: "user", ActorID: user.ID(), ActorIP: input.IP, Action: "login.succeeded",
			TargetType: "user", TargetID: user.ID(), Result: "success",
		})
	})
	if err != nil {
		return LoginResult{}, domain.ErrInternal(err)
	}
	user, err = user.RecordLogin(now)
	if err != nil {
		return LoginResult{}, domain.ErrInternal(err)
	}
	return LoginResult{User: user, SessionToken: sessionToken}, nil
}

func hashedThrottleKey(prefix, value string) string {
	sum := sha256.Sum256([]byte(value))
	return prefix + ":" + hex.EncodeToString(sum[:])
}

func emailThrottleKeys(prefix, email, ip string) []string {
	keys := []string{hashedThrottleKey(prefix+":email", email)}
	if ip = strings.TrimSpace(ip); ip != "" {
		keys = append(keys, prefix+":ip:"+truncate(ip, 64))
	}
	return keys
}

func (s *AuthService) checkThrottle(ctx context.Context, keys []string, now time.Time) error {
	if s.opts.Throttle == nil {
		return nil
	}
	for _, key := range keys {
		blocked, err := s.opts.Throttle.Blocked(ctx, key, now)
		if err != nil {
			return domain.ErrInternal(err)
		}
		if blocked {
			return domain.ErrRateLimited()
		}
	}
	return nil
}

func (s *AuthService) recordThrottle(ctx context.Context, keys []string, now time.Time, window time.Duration, maxAttempts int) error {
	if s.opts.Throttle == nil {
		return nil
	}
	for _, key := range keys {
		if _, err := s.opts.Throttle.RecordFailure(ctx, key, now, window, maxAttempts); err != nil {
			return domain.ErrInternal(err)
		}
	}
	return nil
}

// SessionUser 返回当前会话与用户。
type SessionUser struct {
	Session domain.Session
	User    domain.User
}

// CurrentSession 校验会话并刷新最近活动时间。
func (s *AuthService) CurrentSession(ctx context.Context, sessionToken string) (SessionUser, error) {
	if strings.TrimSpace(sessionToken) == "" {
		return SessionUser{}, domain.ErrSessionInvalid()
	}
	now := s.now()
	session, err := s.opts.Sessions.FindActiveByTokenHash(ctx, crypto.HashToken(sessionToken), now)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return SessionUser{}, domain.ErrSessionInvalid()
		}
		return SessionUser{}, domain.ErrInternal(err)
	}
	user, err := s.opts.Users.FindByID(ctx, session.UserID)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return SessionUser{}, domain.ErrSessionInvalid()
		}
		return SessionUser{}, domain.ErrInternal(err)
	}
	if user.Status() != domain.UserActive {
		return SessionUser{}, domain.ErrSessionInvalid()
	}
	idle := now.Add(s.opts.SessionIdleTTL)
	if idle.After(session.AbsoluteExpiresAt) {
		idle = session.AbsoluteExpiresAt
	}
	if err := s.opts.Sessions.Touch(ctx, session.ID, now, idle); err != nil {
		return SessionUser{}, domain.ErrInternal(err)
	}
	session.LastSeenAt = now
	session.IdleExpiresAt = idle
	return SessionUser{Session: session, User: user}, nil
}

// Logout 撤销当前会话。
func (s *AuthService) Logout(ctx context.Context, sessionToken string) error {
	if strings.TrimSpace(sessionToken) == "" {
		return nil
	}
	now := s.now()
	session, err := s.opts.Sessions.FindActiveByTokenHash(ctx, crypto.HashToken(sessionToken), now)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return nil
		}
		return domain.ErrInternal(err)
	}
	if err := s.opts.Sessions.Revoke(ctx, session.ID, "logout", now); err != nil {
		return domain.ErrInternal(err)
	}
	if err := s.recordAudit(ctx, auditdomain.AuditEvent{
		ActorType: "user", ActorID: session.UserID, ActorIP: session.IP, Action: "logout",
		TargetType: "session", TargetID: session.ID, Result: "success",
	}); err != nil {
		return domain.ErrInternal(err)
	}
	return nil
}

// RequestPasswordReset 请求密码重置邮件；无论账号是否存在都返回成功。
func (s *AuthService) RequestPasswordReset(ctx context.Context, email, ip string) error {
	normalized, err := normalizeEmail(email)
	if err != nil {
		return nil
	}
	now := s.now()
	throttleKeys := emailThrottleKeys("password_reset", normalized, ip)
	if err := s.checkThrottle(ctx, throttleKeys, now); err != nil {
		return err
	}
	user, err := s.opts.Users.FindByEmail(ctx, normalized)
	if err != nil || user.Status() != domain.UserActive {
		return s.recordThrottle(ctx, throttleKeys, now, s.opts.ResetWindow, s.opts.ResetMaxAttempts)
	}
	token, tokenHash, err := newToken()
	if err != nil {
		return domain.ErrInternal(err)
	}
	tokenID, err := ids.New()
	if err != nil {
		return domain.ErrInternal(err)
	}
	reset := domain.OneTimeToken{
		ID: tokenID, Purpose: domain.TokenPasswordReset, TokenHash: tokenHash,
		SubjectType: domain.SubjectUser, SubjectID: user.ID(),
		CreatedAt: now, ExpiresAt: now.Add(s.opts.PasswordResetTTL),
	}
	if err := s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
		if err := s.opts.Tokens.InvalidateBySubject(txCtx, domain.SubjectUser, user.ID(), domain.TokenPasswordReset, now); err != nil {
			return err
		}
		if err := s.opts.Tokens.Create(txCtx, reset); err != nil {
			return err
		}
		link := s.link("/reset-password", token)
		if err := s.enqueueEmail(txCtx, user.Email(), "重置你的 LionIAM 密码",
			fmt.Sprintf("请在 %s 内打开链接重置密码：%s", s.opts.PasswordResetTTL, link), user.ID()); err != nil {
			return err
		}
		if err := s.recordAudit(txCtx, auditdomain.AuditEvent{
			ActorType: "anonymous", Action: "password.reset_requested",
			TargetType: "user", TargetID: user.ID(), Result: "success",
		}); err != nil {
			return err
		}
		return s.recordThrottle(txCtx, throttleKeys, now, s.opts.ResetWindow, s.opts.ResetMaxAttempts)
	}); err != nil {
		return domain.ErrInternal(err)
	}
	return nil
}

// ResetPassword 使用重置令牌设置新密码并撤销全部会话。
func (s *AuthService) ResetPassword(ctx context.Context, rawToken, password string) error {
	if err := crypto.ValidatePassword(password); err != nil {
		return domain.ErrBadRequest(err.Error())
	}
	now := s.now()
	return s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
		token, err := s.opts.Tokens.Consume(txCtx, crypto.HashToken(rawToken), domain.TokenPasswordReset, now)
		if err != nil {
			if errors.Is(err, domain.ErrNotFound) {
				return domain.ErrTokenInvalid()
			}
			return err
		}
		user, err := s.opts.Users.FindByID(txCtx, token.SubjectID)
		if err != nil {
			if errors.Is(err, domain.ErrNotFound) {
				return domain.ErrTokenInvalid()
			}
			return err
		}
		passwordHash, err := crypto.HashPassword(password)
		if err != nil {
			return err
		}
		credentialID, idErr := ids.New()
		if idErr != nil {
			return idErr
		}
		if err := s.opts.Credentials.Upsert(txCtx, domain.Credential{
			ID: credentialID, UserID: user.ID(), Type: "password", SecretHash: passwordHash,
			Status: "active", CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			return err
		}
		user, err = user.MarkPasswordChanged(now)
		if err != nil {
			return err
		}
		if err := s.opts.Users.Update(txCtx, user); err != nil {
			return err
		}
		if err := s.opts.Sessions.RevokeByUserID(txCtx, user.ID(), "password_reset", now); err != nil {
			return err
		}
		return s.recordAudit(txCtx, auditdomain.AuditEvent{
			ActorType: "user", ActorID: user.ID(), Action: "password.reset_succeeded",
			TargetType: "user", TargetID: user.ID(), Result: "success",
		})
	})
}

func (s *AuthService) recordAudit(ctx context.Context, event auditdomain.AuditEvent) error {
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
	if event.ActorType == "" {
		event.ActorType = "system"
	}
	if event.Result == "" {
		event.Result = "success"
	}
	if event.ActorIP != "" && net.ParseIP(event.ActorIP) == nil {
		event.ActorIP = ""
	}
	return s.opts.Audit.Record(ctx, event)
}

func (s *AuthService) now() time.Time {
	return s.opts.Clock.Now().UTC()
}

func (s *AuthService) link(path, token string) string {
	return strings.TrimRight(s.opts.AuthUIBaseURL, "/") + path + "?token=" + url.QueryEscape(token)
}

func (s *AuthService) enqueueEmail(ctx context.Context, to, subject, text, aggregateID string) error {
	eventID, err := ids.New()
	if err != nil {
		return err
	}
	payloadValue := auditdomain.EmailSendPayload{To: []string{to}, Subject: subject}
	if s.opts.EmailCipher != nil {
		sealed, err := s.opts.EmailCipher.SealString(text)
		if err != nil {
			return err
		}
		payloadValue.TextCiphertext = sealed
	} else {
		payloadValue.Text = text
	}
	payload, err := json.Marshal(payloadValue)
	if err != nil {
		return err
	}
	return s.opts.Outbox.Enqueue(ctx, auditdomain.OutboxEvent{
		ID: eventID, EventType: auditdomain.EventEmailSend,
		AggregateType: "identity", AggregateID: aggregateID,
		Payload: payload, AvailableAt: s.now(),
	})
}

func newToken() (string, string, error) {
	raw, err := crypto.RandomToken()
	if err != nil {
		return "", "", err
	}
	return raw, crypto.HashToken(raw), nil
}

func normalizeEmail(raw string) (string, error) {
	value := strings.ToLower(strings.TrimSpace(raw))
	if value == "" || strings.ContainsAny(value, "\r\n") {
		return "", domain.ErrBadRequest("invalid email")
	}
	address, err := mail.ParseAddress(value)
	if err != nil || address.Address != value || !strings.Contains(value, "@") {
		return "", domain.ErrBadRequest("invalid email")
	}
	return value, nil
}

func truncate(value string, max int) string {
	if len(value) <= max {
		return value
	}
	return value[:max]
}
