// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: identity/service 通用认证驱动登录服务
// +----------------------------------------------------------------------
package service

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	auditdomain "github.com/darkerjoe/lioniam/audit/domain"
	"github.com/darkerjoe/lioniam/identity/authn"
	"github.com/darkerjoe/lioniam/identity/domain"
	"github.com/darkerjoe/lioniam/platform/clock"
	"github.com/darkerjoe/lioniam/platform/crypto"
	"github.com/darkerjoe/lioniam/platform/ids"
	"github.com/darkerjoe/lioniam/platform/security"
)

// SecretResolver resolves provider secret references to in-memory values.
type SecretResolver interface {
	Resolve(ctx context.Context, refs []byte) (map[string]string, error)
}

// AuthMethodPolicy returns the login methods enabled for an application.
type AuthMethodPolicy interface {
	AllowedAuthMethods(ctx context.Context, applicationID string) ([]string, error)
}

// AuthenticationOptions are the dependencies of the new driver-based
// authentication service. It intentionally does not depend on the legacy
// credential/registration repositories.
type AuthenticationOptions struct {
	Users              domain.UserRepository
	Authenticators     domain.AuthenticatorRepository
	Aliases            domain.IdentityAliasRepository
	Challenges         domain.AuthChallengeRepository
	Providers          domain.AuthProviderRepository
	Sessions           domain.SessionRepository
	Tx                 TxManager
	Audit              AuditWriter
	Outbox             Outbox
	Registry           *authn.Registry
	Throttle           security.Throttle
	Clock              clock.Clock
	Secrets            SecretResolver
	Methods            AuthMethodPolicy
	Invitations        InvitationService
	EmailCipher        *crypto.EmailCipher
	AuthUIBaseURL      string
	SessionIdleTTL     time.Duration
	SessionAbsoluteTTL time.Duration
	OTP                time.Duration
	OTPMaxAttempts     int
	LoginMaxFailures   int
	LoginWindow        time.Duration
	PasswordResetTTL   time.Duration
	ResetMaxAttempts   int
	ResetWindow        time.Duration
}

type AuthenticationService struct {
	opts AuthenticationOptions
}

func NewAuthentication(opts AuthenticationOptions) (*AuthenticationService, error) {
	if opts.Users == nil || opts.Authenticators == nil || opts.Aliases == nil ||
		opts.Challenges == nil || opts.Providers == nil || opts.Sessions == nil {
		return nil, fmt.Errorf("identity authentication: repositories are required")
	}
	if opts.Tx == nil || opts.Audit == nil {
		return nil, fmt.Errorf("identity authentication: transaction and audit are required")
	}
	if opts.Registry == nil {
		return nil, fmt.Errorf("identity authentication: driver registry is required")
	}
	if opts.Clock == nil {
		opts.Clock = clock.System{}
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
	if opts.OTP <= 0 {
		opts.OTP = 5 * time.Minute
	}
	if opts.OTPMaxAttempts <= 0 {
		opts.OTPMaxAttempts = 5
	}
	if opts.PasswordResetTTL <= 0 {
		opts.PasswordResetTTL = 30 * time.Minute
	}
	if opts.ResetMaxAttempts <= 0 {
		opts.ResetMaxAttempts = 5
	}
	if opts.ResetWindow <= 0 {
		opts.ResetWindow = 15 * time.Minute
	}
	return &AuthenticationService{opts: opts}, nil
}

type PasswordLoginInput struct {
	Identifier    string
	Password      string
	ApplicationID string
	RequestID     string
	IP            string
	UserAgent     string
}

// LoginPassword authenticates a local password authenticator and creates an
// IAM session. Unknown accounts perform a dummy PBKDF2 check to avoid a
// trivial account-enumeration timing signal.
func (s *AuthenticationService) ListMethods(ctx context.Context, applicationID string) ([]string, error) {
	if s.opts.Methods == nil {
		return []string{authn.MethodPassword}, nil
	}
	if strings.TrimSpace(applicationID) == "" {
		return []string{authn.MethodPassword}, nil
	}
	methods, err := s.opts.Methods.AllowedAuthMethods(ctx, applicationID)
	if err != nil {
		return nil, domain.ErrInternal(err)
	}
	if len(methods) == 0 {
		return []string{authn.MethodPassword}, nil
	}
	return methods, nil
}

func (s *AuthenticationService) LoginPassword(ctx context.Context, input PasswordLoginInput) (LoginResult, error) {
	identifier := strings.TrimSpace(input.Identifier)
	if identifier == "" {
		return LoginResult{}, domain.ErrInvalidCredentials()
	}
	now := s.now()
	throttleKeys := emailThrottleKeys("login", identifier, input.IP)
	if err := s.checkThrottle(ctx, throttleKeys, now); err != nil {
		return LoginResult{}, err
	}
	aliasType := "username"
	lookup := identifier
	if strings.Contains(identifier, "@") {
		normalized, err := normalizeEmail(identifier)
		if err == nil {
			aliasType, lookup = "email", normalized
		}
	} else {
		lookup = strings.ToLower(identifier)
	}
	alias, aliasErr := s.opts.Aliases.FindByKey(ctx, "global", aliasType, lookup)
	if aliasErr != nil && !errors.Is(aliasErr, domain.ErrNotFound) {
		return LoginResult{}, domain.ErrInternal(aliasErr)
	}
	var authenticator domain.Authenticator
	var user domain.User
	if aliasErr == nil && strings.TrimSpace(alias.AuthenticatorID) != "" {
		var findErr error
		authenticator, findErr = s.opts.Authenticators.FindByID(ctx, alias.AuthenticatorID)
		if findErr == nil {
			user, findErr = s.opts.Users.FindByID(ctx, authenticator.UserID)
		}
		if findErr != nil && !errors.Is(findErr, domain.ErrNotFound) {
			return LoginResult{}, domain.ErrInternal(findErr)
		}
		if findErr != nil {
			aliasErr = domain.ErrNotFound
		}
	}
	passwordHash := crypto.DummyPasswordHash
	if aliasErr == nil && authenticator.Status == domain.AuthenticatorActive && authenticator.Method == authn.MethodPassword {
		passwordHash = authenticator.SecretHash
	}
	matched, verifyErr := crypto.VerifyPassword(passwordHash, input.Password)
	if aliasErr != nil || verifyErr != nil || !matched || user.ID() == "" || user.Status() != domain.UserActive {
		if err := s.recordThrottle(ctx, throttleKeys, now); err != nil {
			return LoginResult{}, err
		}
		actorType, actorID := "anonymous", ""
		if aliasErr == nil && user.ID() != "" {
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
	if s.opts.Throttle != nil {
		_ = s.opts.Throttle.Reset(ctx, throttleKeys[0])
	}
	user, token, err := s.issueSession(ctx, user, authn.MethodPassword, "password", input.IP, input.UserAgent, now)
	if err != nil {
		return LoginResult{}, err
	}
	_ = authenticator
	return LoginResult{
		User: user, SessionToken: token, RequestID: input.RequestID, ApplicationID: input.ApplicationID,
	}, nil
}

func (s *AuthenticationService) issueSession(
	ctx context.Context,
	user domain.User,
	method, provider, ip, userAgent string,
	now time.Time,
) (domain.User, string, error) {
	sessionToken, tokenHash, err := newToken()
	if err != nil {
		return domain.User{}, "", domain.ErrInternal(err)
	}
	sessionID, err := ids.New()
	if err != nil {
		return domain.User{}, "", domain.ErrInternal(err)
	}
	session := domain.Session{
		ID: sessionID, TokenHash: tokenHash, UserID: user.ID(),
		AuthMethod: method, AuthProvider: provider,
		AuthenticatedAt: now, CreatedAt: now, LastSeenAt: now,
		IdleExpiresAt: now.Add(s.opts.SessionIdleTTL), AbsoluteExpiresAt: now.Add(s.opts.SessionAbsoluteTTL),
		IP: truncate(ip, 64), UserAgent: truncate(userAgent, 512),
	}
	if err := s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
		if err := s.opts.Sessions.Create(txCtx, session); err != nil {
			return err
		}
		if err := s.opts.Users.UpdateLastLogin(txCtx, user.ID(), now); err != nil {
			return err
		}
		return s.recordAudit(txCtx, auditdomain.AuditEvent{
			ActorType: "user", ActorID: user.ID(), ActorIP: ip, Action: "login.succeeded",
			TargetType: "user", TargetID: user.ID(), Result: "success",
		})
	}); err != nil {
		return domain.User{}, "", domain.ErrInternal(err)
	}
	updated, err := user.RecordLogin(now)
	if err != nil {
		return domain.User{}, "", domain.ErrInternal(err)
	}
	return updated, sessionToken, nil
}

func (s *AuthenticationService) checkThrottle(ctx context.Context, keys []string, now time.Time) error {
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

func (s *AuthenticationService) recordThrottle(ctx context.Context, keys []string, now time.Time) error {
	if s.opts.Throttle == nil {
		return nil
	}
	for _, key := range keys {
		if _, err := s.opts.Throttle.RecordFailure(ctx, key, now, s.opts.LoginWindow, s.opts.LoginMaxFailures); err != nil {
			return domain.ErrInternal(err)
		}
	}
	return nil
}

func (s *AuthenticationService) recordAudit(ctx context.Context, event auditdomain.AuditEvent) error {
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

func (s *AuthenticationService) now() time.Time { return s.opts.Clock.Now() }
