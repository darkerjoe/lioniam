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
	Sessions      domain.SessionRepository
	Tx            TxManager
	Outbox        Outbox
	Audit         AuditWriter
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
	if opts.Users == nil || opts.Sessions == nil {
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

// LoginResult 是登录结果。
type LoginResult struct {
	User          domain.User
	SessionToken  string
	RequestID     string
	ApplicationID string
}

// Login 校验密码并建立 IAM 会话。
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
