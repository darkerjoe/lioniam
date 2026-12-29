// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: identity/service 已登录用户绑定已验证邮箱
// +----------------------------------------------------------------------
package service

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	auditdomain "github.com/darkerjoe/lioniam/audit/domain"
	"github.com/darkerjoe/lioniam/identity/authn"
	"github.com/darkerjoe/lioniam/identity/domain"
	"github.com/darkerjoe/lioniam/platform/crypto"
	"github.com/darkerjoe/lioniam/platform/ids"
)

type EmailBindingStartInput struct {
	UserID string
	Email  string
	IP     string
}

type EmailBindingStartResult struct {
	ChallengeID string
	ExpiresAt   time.Time
}

type EmailBindingCompleteInput struct {
	UserID      string
	ChallengeID string
	Code        string
	IP          string
}

func (s *AuthenticationService) StartEmailBinding(ctx context.Context, input EmailBindingStartInput) (EmailBindingStartResult, error) {
	userID := strings.TrimSpace(input.UserID)
	if userID == "" {
		return EmailBindingStartResult{}, domain.ErrBadRequest("user is required")
	}
	normalized, err := normalizeEmail(input.Email)
	if err != nil {
		return EmailBindingStartResult{}, domain.ErrBadRequest("email is required")
	}
	user, err := s.opts.Users.FindByID(ctx, userID)
	if err != nil || user.Status() != domain.UserActive {
		return EmailBindingStartResult{}, domain.ErrInvalidCredentials()
	}
	if strings.TrimSpace(user.Email()) != "" {
		return EmailBindingStartResult{}, domain.ErrAuthnConflict
	}
	if err := s.ensureEmailAvailable(ctx, normalized); err != nil {
		return EmailBindingStartResult{}, err
	}
	if s.opts.Outbox == nil {
		return EmailBindingStartResult{}, domain.ErrUnavailable("email delivery is not configured")
	}
	now := s.now()
	keys := emailThrottleKeys("email:bind", normalized, input.IP)
	if err := s.checkThrottle(ctx, keys, now); err != nil {
		return EmailBindingStartResult{}, err
	}
	code, err := generateOTP()
	if err != nil {
		return EmailBindingStartResult{}, domain.ErrInternal(err)
	}
	challengeID, err := ids.New()
	if err != nil {
		return EmailBindingStartResult{}, domain.ErrInternal(err)
	}
	challenge := domain.AuthChallenge{
		ID: challengeID, Purpose: "bind", Method: authn.MethodEmail, Driver: authn.MethodEmail,
		UserID: userID, Identifier: normalized, ChallengeHash: crypto.HashToken(code),
		MaxAttempts: s.opts.OTPMaxAttempts, ExpiresAt: now.Add(s.opts.OTP),
		Metadata: []byte(`{}`), CreatedAt: now, UpdatedAt: now,
	}
	if err := s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
		if err := s.opts.Challenges.Create(txCtx, challenge); err != nil {
			return err
		}
		if err := s.enqueueEmailBindingEmail(txCtx, normalized, code, userID); err != nil {
			return err
		}
		if err := s.recordThrottle(txCtx, keys, now); err != nil {
			return err
		}
		return s.recordAudit(txCtx, auditdomain.AuditEvent{
			ActorType: "user", ActorID: userID, ActorIP: input.IP, Action: "authenticator.binding_requested",
			TargetType: "user", TargetID: userID, Result: "success", Reason: authn.MethodEmail,
		})
	}); err != nil {
		return EmailBindingStartResult{}, domain.ErrInternal(err)
	}
	return EmailBindingStartResult{ChallengeID: challengeID, ExpiresAt: challenge.ExpiresAt}, nil
}

func (s *AuthenticationService) CompleteEmailBinding(ctx context.Context, input EmailBindingCompleteInput) (domain.Authenticator, error) {
	if strings.TrimSpace(input.UserID) == "" || strings.TrimSpace(input.ChallengeID) == "" || strings.TrimSpace(input.Code) == "" {
		return domain.Authenticator{}, domain.ErrBadRequest("user, challenge_id and code are required")
	}
	now := s.now()
	challenge, err := s.opts.Challenges.FindByID(ctx, input.ChallengeID)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return domain.Authenticator{}, domain.ErrInvalidCredentials()
		}
		return domain.Authenticator{}, domain.ErrInternal(err)
	}
	if challenge.Purpose != "bind" || challenge.Method != authn.MethodEmail || challenge.UserID != input.UserID ||
		challenge.ConsumedAt != nil || !challenge.ExpiresAt.After(now) || challenge.Attempts >= challenge.MaxAttempts {
		return domain.Authenticator{}, domain.ErrInvalidCredentials()
	}
	challenge.Attempts++
	if subtle.ConstantTimeCompare([]byte(crypto.HashToken(strings.TrimSpace(input.Code))), []byte(challenge.ChallengeHash)) != 1 {
		challenge.UpdatedAt = now
		if challenge.Attempts >= challenge.MaxAttempts {
			challenge.ConsumedAt = &now
		}
		if err := s.opts.Challenges.Update(ctx, challenge); err != nil {
			return domain.Authenticator{}, domain.ErrInternal(err)
		}
		return domain.Authenticator{}, domain.ErrInvalidCredentials()
	}
	if err := s.opts.Challenges.Consume(ctx, challenge.ID, now); err != nil {
		return domain.Authenticator{}, domain.ErrInvalidCredentials()
	}
	user, err := s.opts.Users.FindByID(ctx, input.UserID)
	if err != nil || user.Status() != domain.UserActive {
		return domain.Authenticator{}, domain.ErrInvalidCredentials()
	}
	if strings.TrimSpace(user.Email()) != "" {
		return domain.Authenticator{}, domain.ErrAuthnConflict
	}
	if err := s.ensureEmailAvailable(ctx, challenge.Identifier); err != nil {
		return domain.Authenticator{}, err
	}
	boundUser, err := user.BindEmail(challenge.Identifier, now)
	if err != nil {
		return domain.Authenticator{}, domain.ErrBadRequest("email is invalid")
	}
	authenticatorID, err := ids.New()
	if err != nil {
		return domain.Authenticator{}, domain.ErrInternal(err)
	}
	authenticator := domain.Authenticator{
		ID: authenticatorID, UserID: user.ID(), Method: authn.MethodEmail, Driver: authn.MethodEmail,
		Subject: challenge.Identifier, Identifier: challenge.Identifier, VerifiedAt: &now,
		Status: domain.AuthenticatorActive, Metadata: []byte(`{}`), CreatedAt: now, UpdatedAt: now,
	}
	if err := s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
		if err := s.opts.Authenticators.Create(txCtx, authenticator); err != nil {
			return err
		}
		aliasID, idErr := ids.New()
		if idErr != nil {
			return idErr
		}
		if err := s.opts.Aliases.Create(txCtx, domain.IdentityAlias{
			ID: aliasID, UserID: user.ID(), AuthenticatorID: authenticatorID, Namespace: "global",
			AliasType: "email", AliasValue: challenge.Identifier, VerifiedAt: now, CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			return err
		}
		if err := s.opts.Users.Update(txCtx, boundUser); err != nil {
			return err
		}
		return s.recordAudit(txCtx, auditdomain.AuditEvent{
			ActorType: "user", ActorID: user.ID(), ActorIP: input.IP, Action: "authenticator.bound",
			TargetType: "authenticator", TargetID: authenticatorID, Result: "success", Reason: authn.MethodEmail,
		})
	}); err != nil {
		if errors.Is(err, domain.ErrAuthnConflict) {
			return domain.Authenticator{}, domain.ErrAuthnConflict
		}
		return domain.Authenticator{}, domain.ErrInternal(err)
	}
	return authenticator, nil
}

func (s *AuthenticationService) ensureEmailAvailable(ctx context.Context, normalized string) error {
	if _, err := s.opts.Aliases.FindByKey(ctx, "global", "email", normalized); err == nil {
		return domain.ErrAuthnConflict
	} else if !errors.Is(err, domain.ErrNotFound) {
		return domain.ErrInternal(err)
	}
	if _, err := s.opts.Users.FindByEmail(ctx, normalized); err == nil {
		return domain.ErrAuthnConflict
	} else if !errors.Is(err, domain.ErrNotFound) {
		return domain.ErrInternal(err)
	}
	return nil
}

func (s *AuthenticationService) enqueueEmailBindingEmail(ctx context.Context, to, code, aggregateID string) error {
	eventID, err := ids.New()
	if err != nil {
		return err
	}
	payloadValue := auditdomain.EmailSendPayload{To: []string{to}, Subject: "验证你的 LionIAM 邮箱"}
	text := fmt.Sprintf("你的 LionIAM 邮箱验证码是：%s，有效期 %s。请勿向他人透露。", code, s.opts.OTP)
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
		ID: eventID, EventType: auditdomain.EventEmailSend, AggregateType: "identity",
		AggregateID: aggregateID, Payload: payload, AvailableAt: s.now(),
	})
}
