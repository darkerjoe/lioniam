// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: identity/service 已登录用户认证器绑定与管理
// +----------------------------------------------------------------------
package service

import (
	"context"
	"crypto/subtle"
	"errors"
	"strings"

	auditdomain "github.com/darkerjoe/lioniam/audit/domain"
	"github.com/darkerjoe/lioniam/identity/authn"
	"github.com/darkerjoe/lioniam/identity/domain"
	"github.com/darkerjoe/lioniam/platform/crypto"
	"github.com/darkerjoe/lioniam/platform/ids"
)

type SMSBindingStartInput struct {
	UserID    string
	Phone     string
	RequestID string
	IP        string
}

type SMSBindingCompleteInput struct {
	UserID      string
	ChallengeID string
	Code        string
	IP          string
}

func (s *AuthenticationService) StartSMSBinding(ctx context.Context, input SMSBindingStartInput) (SMSStartResult, error) {
	userID := strings.TrimSpace(input.UserID)
	if userID == "" {
		return SMSStartResult{}, domain.ErrBadRequest("user is required")
	}
	user, err := s.opts.Users.FindByID(ctx, userID)
	if err != nil {
		return SMSStartResult{}, domain.ErrInvalidCredentials()
	}
	if user.Status() != domain.UserActive {
		return SMSStartResult{}, domain.ErrInvalidCredentials()
	}
	phone := normalizePhone(input.Phone)
	if phone == "" {
		return SMSStartResult{}, domain.ErrBadRequest("phone is required")
	}
	if _, err := s.opts.Aliases.FindByKey(ctx, "global", "phone", phone); err == nil {
		return SMSStartResult{}, domain.ErrAuthnConflict
	} else if !errors.Is(err, domain.ErrNotFound) {
		return SMSStartResult{}, domain.ErrInternal(err)
	}
	return s.startSMS(ctx, "bind", userID, SMSStartInput{
		ApplicationID: "", Phone: phone, RequestID: input.RequestID, IP: input.IP,
	})
}

func (s *AuthenticationService) CompleteSMSBinding(ctx context.Context, input SMSBindingCompleteInput) (domain.Authenticator, error) {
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
	if challenge.Purpose != "bind" || challenge.Method != authn.MethodSMS || challenge.UserID != input.UserID ||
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
	if _, err := s.opts.Aliases.FindByKey(ctx, "global", "phone", challenge.Identifier); err == nil {
		return domain.Authenticator{}, domain.ErrAuthnConflict
	} else if !errors.Is(err, domain.ErrNotFound) {
		return domain.Authenticator{}, domain.ErrInternal(err)
	}
	user, err := s.opts.Users.FindByID(ctx, input.UserID)
	if err != nil || user.Status() != domain.UserActive {
		return domain.Authenticator{}, domain.ErrInvalidCredentials()
	}
	provider, err := s.opts.Providers.FindByID(ctx, challenge.ProviderID)
	if err != nil {
		return domain.Authenticator{}, domain.ErrUnavailable("authentication provider is unavailable")
	}
	_, _, driver, err := s.resolveProvider(ctx, challenge.ApplicationID, authn.MethodSMS, provider.Key)
	if err != nil {
		return domain.Authenticator{}, err
	}
	if _, ok := driver.(authn.OTPDriver); !ok {
		return domain.Authenticator{}, domain.ErrUnavailable("sms driver is unavailable")
	}
	authenticatorID, err := ids.New()
	if err != nil {
		return domain.Authenticator{}, domain.ErrInternal(err)
	}
	authenticator := domain.Authenticator{
		ID: authenticatorID, UserID: input.UserID, Method: authn.MethodSMS, Driver: provider.Driver,
		ProviderID: provider.ID, Subject: challenge.Identifier, Identifier: challenge.Identifier,
		VerifiedAt: &now, Status: domain.AuthenticatorActive, Metadata: []byte(`{}`), CreatedAt: now, UpdatedAt: now,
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
			ID: aliasID, UserID: input.UserID, AuthenticatorID: authenticatorID, Namespace: "global",
			AliasType: "phone", AliasValue: challenge.Identifier, VerifiedAt: now, CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			return err
		}
		return s.recordAudit(txCtx, auditdomain.AuditEvent{
			ActorType: "user", ActorID: input.UserID, ActorIP: input.IP, Action: "authenticator.bound",
			TargetType: "authenticator", TargetID: authenticatorID, Result: "success", Reason: "sms",
		})
	}); err != nil {
		if errors.Is(err, domain.ErrAuthnConflict) {
			return domain.Authenticator{}, domain.ErrAuthnConflict
		}
		return domain.Authenticator{}, domain.ErrInternal(err)
	}
	return authenticator, nil
}

func (s *AuthenticationService) ListAuthenticators(ctx context.Context, userID string) ([]domain.Authenticator, error) {
	items, err := s.opts.Authenticators.FindByUserID(ctx, userID)
	if err != nil {
		return nil, domain.ErrInternal(err)
	}
	result := make([]domain.Authenticator, 0, len(items))
	for _, item := range items {
		if item.Status == domain.AuthenticatorActive {
			result = append(result, item)
		}
	}
	return result, nil
}

func (s *AuthenticationService) RemoveAuthenticator(ctx context.Context, userID, authenticatorID, ip string) error {
	items, err := s.ListAuthenticators(ctx, userID)
	if err != nil {
		return err
	}
	if len(items) <= 1 {
		return domain.ErrBadRequest("cannot remove the last authenticator")
	}
	var target domain.Authenticator
	found := false
	for _, item := range items {
		if item.ID == authenticatorID {
			target, found = item, true
			break
		}
	}
	if !found {
		return domain.ErrNotFound
	}
	aliases, err := s.opts.Aliases.FindByUserID(ctx, userID)
	if err != nil {
		return domain.ErrInternal(err)
	}
	if err := s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
		if err := s.opts.Authenticators.Revoke(txCtx, authenticatorID, "user_unbound", s.now()); err != nil {
			return err
		}
		for _, alias := range aliases {
			if alias.AuthenticatorID == authenticatorID {
				if err := s.opts.Aliases.Delete(txCtx, alias.ID); err != nil {
					return err
				}
			}
		}
		if target.Method == authn.MethodEmail {
			user, findErr := s.opts.Users.FindByID(txCtx, userID)
			if findErr != nil {
				return findErr
			}
			updated, unbindErr := user.UnbindEmail(target.Identifier, s.now())
			if unbindErr != nil {
				return unbindErr
			}
			if err := s.opts.Users.Update(txCtx, updated); err != nil {
				return err
			}
		}
		return s.recordAudit(txCtx, auditdomain.AuditEvent{
			ActorType: "user", ActorID: userID, ActorIP: ip, Action: "authenticator.unbound",
			TargetType: "authenticator", TargetID: target.ID, Result: "success", Reason: target.Method,
		})
	}); err != nil {
		return domain.ErrInternal(err)
	}
	return nil
}
