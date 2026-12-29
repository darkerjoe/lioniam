// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: identity/service 密码重置（通用挑战与密码认证器）
// +----------------------------------------------------------------------
package service

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/url"
	"strings"
	"time"

	auditdomain "github.com/darkerjoe/lioniam/audit/domain"
	"github.com/darkerjoe/lioniam/identity/authn"
	"github.com/darkerjoe/lioniam/identity/domain"
	"github.com/darkerjoe/lioniam/platform/crypto"
	"github.com/darkerjoe/lioniam/platform/ids"
)

func (s *AuthenticationService) RequestPasswordReset(ctx context.Context, email, ip string) error {
	normalized, err := normalizeEmail(email)
	if err != nil {
		return nil
	}
	now := s.now()
	keys := emailThrottleKeys("password_reset", normalized, ip)
	if err := s.checkThrottle(ctx, keys, now); err != nil {
		return err
	}
	user, err := s.opts.Users.FindByEmail(ctx, normalized)
	if err != nil || user.Status() != domain.UserActive {
		return s.recordResetThrottle(ctx, keys, now)
	}
	if s.opts.Outbox == nil || strings.TrimSpace(s.opts.AuthUIBaseURL) == "" {
		return domain.ErrUnavailable("password reset delivery is not configured")
	}
	raw, tokenHash, err := newToken()
	if err != nil {
		return domain.ErrInternal(err)
	}
	challengeID, err := ids.New()
	if err != nil {
		return domain.ErrInternal(err)
	}
	challenge := domain.AuthChallenge{
		ID: challengeID, Purpose: "password_reset", Method: authn.MethodPassword, Driver: authn.MethodPassword,
		UserID: user.ID(), Identifier: normalized, ChallengeHash: tokenHash, MaxAttempts: s.opts.ResetMaxAttempts,
		ExpiresAt: now.Add(s.opts.PasswordResetTTL), Metadata: []byte(`{}`), CreatedAt: now, UpdatedAt: now,
	}
	link := strings.TrimRight(s.opts.AuthUIBaseURL, "/") + "/reset-password?token=" + url.QueryEscape(challengeID+"."+raw)
	if err := s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
		if err := s.opts.Challenges.Create(txCtx, challenge); err != nil {
			return err
		}
		if err := s.enqueuePasswordResetEmail(txCtx, user.Email(), link, user.ID()); err != nil {
			return err
		}
		if err := s.recordResetThrottle(txCtx, keys, now); err != nil {
			return err
		}
		return s.recordAudit(txCtx, auditdomain.AuditEvent{
			ActorType: "anonymous", ActorIP: ip, Action: "password.reset_requested",
			TargetType: "user", TargetID: user.ID(), Result: "success",
		})
	}); err != nil {
		log.Printf("password reset request failed: %v", err)
		return domain.ErrInternal(err)
	}
	return nil
}

func (s *AuthenticationService) ResetPassword(ctx context.Context, rawToken, password string) error {
	if err := crypto.ValidatePassword(password); err != nil {
		return domain.ErrBadRequest(err.Error())
	}
	challengeID, raw, ok := splitResetToken(rawToken)
	if !ok {
		return domain.ErrTokenInvalid()
	}
	now := s.now()
	challenge, err := s.opts.Challenges.FindByID(ctx, challengeID)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return domain.ErrTokenInvalid()
		}
		return domain.ErrInternal(err)
	}
	if challenge.Purpose != "password_reset" || challenge.ConsumedAt != nil ||
		!challenge.ExpiresAt.After(now) || challenge.Attempts >= challenge.MaxAttempts {
		return domain.ErrTokenInvalid()
	}
	challenge.Attempts++
	if subtle.ConstantTimeCompare([]byte(crypto.HashToken(raw)), []byte(challenge.ChallengeHash)) != 1 {
		challenge.UpdatedAt = now
		if challenge.Attempts >= challenge.MaxAttempts {
			challenge.ConsumedAt = &now
		}
		if err := s.opts.Challenges.Update(ctx, challenge); err != nil {
			return domain.ErrInternal(err)
		}
		return domain.ErrTokenInvalid()
	}
	user, err := s.opts.Users.FindByID(ctx, challenge.UserID)
	if err != nil || user.Status() != domain.UserActive {
		return domain.ErrTokenInvalid()
	}
	driver, ok := s.opts.Registry.Get(authn.MethodPassword)
	secretDriver, ok := driver.(authn.SecretDriver)
	if !ok {
		return domain.ErrUnavailable("password driver is unavailable")
	}
	passwordHash, err := secretDriver.HashSecret(ctx, password, authn.Provider{})
	if err != nil {
		return domain.ErrBadRequest("password is invalid")
	}
	var authenticator domain.Authenticator
	found := false
	items, err := s.opts.Authenticators.FindByUserID(ctx, user.ID())
	if err != nil {
		return domain.ErrInternal(err)
	}
	for _, item := range items {
		if item.Method == authn.MethodPassword && item.Status == domain.AuthenticatorActive {
			authenticator, found = item, true
			break
		}
	}
	if !found {
		authenticatorID, idErr := ids.New()
		if idErr != nil {
			return domain.ErrInternal(idErr)
		}
		authenticator = domain.Authenticator{
			ID: authenticatorID, UserID: user.ID(), Method: authn.MethodPassword, Driver: authn.MethodPassword,
			Subject: user.Email(), Identifier: user.Email(), VerifiedAt: &now, Status: domain.AuthenticatorActive,
			Metadata: []byte(`{}`), CreatedAt: now, UpdatedAt: now,
		}
	}
	authenticator.SecretHash = passwordHash
	authenticator.Status = domain.AuthenticatorActive
	authenticator.UpdatedAt = now
	user, err = user.MarkPasswordChanged(now)
	if err != nil {
		return domain.ErrInternal(err)
	}
	tokenErr := domain.ErrTokenInvalid()
	if err := s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
		if err := s.opts.Challenges.Consume(txCtx, challenge.ID, now); err != nil {
			return tokenErr
		}
		if found {
			if err := s.opts.Authenticators.Update(txCtx, authenticator); err != nil {
				return err
			}
		} else if err := s.opts.Authenticators.Create(txCtx, authenticator); err != nil {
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
	}); err != nil {
		if err == tokenErr {
			return tokenErr
		}
		return domain.ErrInternal(err)
	}
	return nil
}

func splitResetToken(token string) (string, string, bool) {
	parts := strings.SplitN(strings.TrimSpace(token), ".", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", false
	}
	return parts[0], parts[1], true
}

func (s *AuthenticationService) enqueuePasswordResetEmail(ctx context.Context, to, link, aggregateID string) error {
	eventID, err := ids.New()
	if err != nil {
		return err
	}
	payloadValue := auditdomain.EmailSendPayload{To: []string{to}, Subject: "重置你的 LionIAM 密码"}
	text := fmt.Sprintf("请在 %s 内打开链接重置密码：%s", s.opts.PasswordResetTTL, link)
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

func (s *AuthenticationService) recordResetThrottle(ctx context.Context, keys []string, now time.Time) error {
	if s.opts.Throttle == nil {
		return nil
	}
	for _, key := range keys {
		if _, err := s.opts.Throttle.RecordFailure(ctx, key, now, s.opts.ResetWindow, s.opts.ResetMaxAttempts); err != nil {
			return domain.ErrInternal(err)
		}
	}
	return nil
}
