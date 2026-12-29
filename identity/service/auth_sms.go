// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: identity/service 短信验证码登录
// +----------------------------------------------------------------------
package service

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	auditdomain "github.com/darkerjoe/lioniam/audit/domain"
	"github.com/darkerjoe/lioniam/identity/authn"
	"github.com/darkerjoe/lioniam/identity/domain"
	"github.com/darkerjoe/lioniam/platform/crypto"
	"github.com/darkerjoe/lioniam/platform/ids"
)

type SMSStartInput struct {
	ApplicationID string
	ProviderKey   string
	Phone         string
	RequestID     string
	IP            string
}

type SMSStartResult struct {
	ChallengeID string
	ExpiresAt   time.Time
}

type SMSLoginInput struct {
	ChallengeID string
	Code        string
	IP          string
	UserAgent   string
}

func (s *AuthenticationService) StartSMS(ctx context.Context, input SMSStartInput) (SMSStartResult, error) {
	return s.startSMS(ctx, "login", "", input)
}

func (s *AuthenticationService) startSMS(ctx context.Context, purpose, userID string, input SMSStartInput) (SMSStartResult, error) {
	phone := normalizePhone(input.Phone)
	if phone == "" {
		return SMSStartResult{}, domain.ErrBadRequest("phone is required")
	}
	now := s.now()
	throttleKeys := emailThrottleKeys("sms:send", phone, input.IP)
	if err := s.checkThrottle(ctx, throttleKeys, now); err != nil {
		return SMSStartResult{}, err
	}
	provider, configured, driver, err := s.resolveProvider(ctx, input.ApplicationID, authn.MethodSMS, input.ProviderKey)
	if err != nil {
		return SMSStartResult{}, err
	}
	otpDriver, ok := driver.(authn.OTPDriver)
	if !ok {
		return SMSStartResult{}, domain.ErrUnavailable("sms driver is unavailable")
	}
	code, err := generateOTP()
	if err != nil {
		return SMSStartResult{}, domain.ErrInternal(err)
	}
	challengeID, err := ids.New()
	if err != nil {
		return SMSStartResult{}, domain.ErrInternal(err)
	}
	challenge := domain.AuthChallenge{
		ID: challengeID, Purpose: purpose, Method: authn.MethodSMS, Driver: provider.Driver,
		ProviderID: provider.ID, ApplicationID: input.ApplicationID, RequestID: input.RequestID, UserID: userID,
		Identifier: phone, ChallengeHash: crypto.HashToken(code), Attempts: 0,
		MaxAttempts: s.opts.OTPMaxAttempts, ExpiresAt: now.Add(s.opts.OTP),
		Metadata: []byte(`{}`), CreatedAt: now, UpdatedAt: now,
	}
	if err := s.opts.Challenges.Create(ctx, challenge); err != nil {
		return SMSStartResult{}, domain.ErrInternal(err)
	}
	if err := otpDriver.SendOTP(ctx, authn.OTPRequest{Provider: configured, Phone: phone, Code: code}); err != nil {
		return SMSStartResult{}, domain.ErrUnavailable("sms delivery failed")
	}
	if err := s.recordThrottle(ctx, throttleKeys, now); err != nil {
		return SMSStartResult{}, err
	}
	if err := s.recordAudit(ctx, auditdomain.AuditEvent{
		ActorType: "anonymous", ActorIP: input.IP, Action: "login.challenge.sent",
		TargetType: "authentication", TargetID: challengeID, Result: "success", Reason: "sms",
	}); err != nil {
		return SMSStartResult{}, domain.ErrInternal(err)
	}
	return SMSStartResult{ChallengeID: challengeID, ExpiresAt: challenge.ExpiresAt}, nil
}

func (s *AuthenticationService) LoginSMS(ctx context.Context, input SMSLoginInput) (LoginResult, error) {
	if strings.TrimSpace(input.ChallengeID) == "" || strings.TrimSpace(input.Code) == "" {
		return LoginResult{}, domain.ErrInvalidCredentials()
	}
	now := s.now()
	challenge, err := s.opts.Challenges.FindByID(ctx, input.ChallengeID)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return LoginResult{}, domain.ErrInvalidCredentials()
		}
		return LoginResult{}, domain.ErrInternal(err)
	}
	if challenge.Purpose != "login" || challenge.Method != authn.MethodSMS ||
		challenge.ConsumedAt != nil || !challenge.ExpiresAt.After(now) ||
		challenge.Attempts >= challenge.MaxAttempts {
		return LoginResult{}, domain.ErrInvalidCredentials()
	}
	challenge.Attempts++
	matched := subtle.ConstantTimeCompare([]byte(crypto.HashToken(strings.TrimSpace(input.Code))), []byte(challenge.ChallengeHash)) == 1
	if !matched {
		challenge.UpdatedAt = now
		if challenge.Attempts >= challenge.MaxAttempts {
			challenge.ConsumedAt = &now
		}
		if err := s.opts.Challenges.Update(ctx, challenge); err != nil {
			return LoginResult{}, domain.ErrInternal(err)
		}
		_ = s.recordAudit(ctx, auditdomain.AuditEvent{
			ActorType: "anonymous", ActorIP: input.IP, Action: "login.failed",
			TargetType: "authentication", TargetID: challenge.ID, Result: "denied", Reason: "invalid_credentials",
		})
		return LoginResult{}, domain.ErrInvalidCredentials()
	}
	if err := s.opts.Challenges.Consume(ctx, challenge.ID, now); err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return LoginResult{}, domain.ErrInvalidCredentials()
		}
		return LoginResult{}, domain.ErrInternal(err)
	}
	alias, err := s.opts.Aliases.FindByKey(ctx, "global", "phone", challenge.Identifier)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return LoginResult{}, domain.ErrInvalidCredentials()
		}
		return LoginResult{}, domain.ErrInternal(err)
	}
	authenticator, err := s.opts.Authenticators.FindByID(ctx, alias.AuthenticatorID)
	if err != nil {
		return LoginResult{}, domain.ErrInternal(err)
	}
	user, err := s.opts.Users.FindByID(ctx, authenticator.UserID)
	if err != nil {
		return LoginResult{}, domain.ErrInternal(err)
	}
	if user.Status() != domain.UserActive || authenticator.Status != domain.AuthenticatorActive {
		return LoginResult{}, domain.ErrInvalidCredentials()
	}
	providerKey := challenge.ProviderID
	if challenge.ProviderID != "" {
		if provider, findErr := s.opts.Providers.FindByID(ctx, challenge.ProviderID); findErr == nil {
			providerKey = provider.Key
		}
	}
	user, token, err := s.issueSession(ctx, user, authn.MethodSMS, providerKey, input.IP, input.UserAgent, now)
	if err != nil {
		return LoginResult{}, err
	}
	return LoginResult{User: user, SessionToken: token, RequestID: challenge.RequestID, ApplicationID: challenge.ApplicationID}, nil
}

func normalizePhone(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	var builder strings.Builder
	for index, r := range value {
		switch {
		case r >= '0' && r <= '9':
			builder.WriteRune(r)
		case r == '+' && index == 0:
			builder.WriteRune(r)
		case r == ' ' || r == '-' || r == '(' || r == ')':
			continue
		default:
			return ""
		}
	}
	phone := builder.String()
	if len(phone) < 6 || len(phone) > 32 {
		return ""
	}
	return phone
}

func generateOTP() (string, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err != nil {
		return "", fmt.Errorf("generate otp: %w", err)
	}
	return fmt.Sprintf("%06d", n.Int64()), nil
}
