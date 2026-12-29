// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: identity/service 短信 Enrollment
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

type EnrollmentSMSCompleteInput struct {
	ChallengeID string
	Code        string
	DisplayName string
	IP          string
	UserAgent   string
}

func (s *AuthenticationService) StartEnrollmentSMS(ctx context.Context, input SMSStartInput) (SMSStartResult, error) {
	return s.startSMS(ctx, "enrollment", "", input)
}

func (s *AuthenticationService) CompleteEnrollmentSMS(ctx context.Context, input EnrollmentSMSCompleteInput) (EnrollmentResult, error) {
	if strings.TrimSpace(input.ChallengeID) == "" || strings.TrimSpace(input.Code) == "" || strings.TrimSpace(input.DisplayName) == "" {
		return EnrollmentResult{}, domain.ErrBadRequest("challenge_id, code and display_name are required")
	}
	now := s.now()
	challenge, err := s.opts.Challenges.FindByID(ctx, input.ChallengeID)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return EnrollmentResult{}, domain.ErrInvalidCredentials()
		}
		return EnrollmentResult{}, domain.ErrInternal(err)
	}
	if challenge.Purpose != "enrollment" || challenge.Method != authn.MethodSMS ||
		challenge.ConsumedAt != nil || !challenge.ExpiresAt.After(now) ||
		challenge.Attempts >= challenge.MaxAttempts {
		return EnrollmentResult{}, domain.ErrInvalidCredentials()
	}
	challenge.Attempts++
	matched := subtle.ConstantTimeCompare([]byte(crypto.HashToken(strings.TrimSpace(input.Code))), []byte(challenge.ChallengeHash)) == 1
	if !matched {
		challenge.UpdatedAt = now
		if challenge.Attempts >= challenge.MaxAttempts {
			challenge.ConsumedAt = &now
		}
		if err := s.opts.Challenges.Update(ctx, challenge); err != nil {
			return EnrollmentResult{}, domain.ErrInternal(err)
		}
		return EnrollmentResult{}, domain.ErrInvalidCredentials()
	}
	if err := s.opts.Challenges.Consume(ctx, challenge.ID, now); err != nil {
		return EnrollmentResult{}, domain.ErrInvalidCredentials()
	}
	if _, findErr := s.opts.Aliases.FindByKey(ctx, "global", "phone", challenge.Identifier); findErr == nil {
		return EnrollmentResult{}, domain.ErrAuthnConflict
	} else if !errors.Is(findErr, domain.ErrNotFound) {
		return EnrollmentResult{}, domain.ErrInternal(findErr)
	}
	provider, err := s.opts.Providers.FindByID(ctx, challenge.ProviderID)
	if err != nil {
		return EnrollmentResult{}, domain.ErrUnavailable("authentication provider is unavailable")
	}
	_, configured, driver, err := s.resolveProvider(ctx, challenge.ApplicationID, authn.MethodSMS, provider.Key)
	if err != nil {
		return EnrollmentResult{}, err
	}
	if _, ok := driver.(authn.OTPDriver); !ok {
		return EnrollmentResult{}, domain.ErrUnavailable("sms driver is unavailable")
	}
	userID, err := ids.New()
	if err != nil {
		return EnrollmentResult{}, domain.ErrInternal(err)
	}
	authenticatorID, err := ids.New()
	if err != nil {
		return EnrollmentResult{}, domain.ErrInternal(err)
	}
	user, err := domain.NewUser(domain.NewUserParams{
		ID: userID, DisplayName: strings.TrimSpace(input.DisplayName), Status: domain.UserActive,
		CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		return EnrollmentResult{}, domain.ErrBadRequest(err.Error())
	}
	user = user.RecordCreated(now)
	authenticator := domain.Authenticator{
		ID: authenticatorID, UserID: userID, Method: authn.MethodSMS, Driver: provider.Driver,
		ProviderID: provider.ID, Subject: challenge.Identifier, Identifier: challenge.Identifier,
		VerifiedAt: &now, Status: domain.AuthenticatorActive, Metadata: []byte(`{}`), CreatedAt: now, UpdatedAt: now,
	}
	ticket, ticketChallenge, err := s.newEnrollmentTicket(challenge.ApplicationID, challenge.RequestID, userID, authn.MethodSMS, configured.Driver, now)
	if err != nil {
		return EnrollmentResult{}, err
	}
	if err := s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
		if err := s.opts.Users.Create(txCtx, user); err != nil {
			return err
		}
		if err := s.enqueueEnrollmentEvents(txCtx, user, challenge.ApplicationID, now); err != nil {
			return err
		}
		if err := s.opts.Authenticators.Create(txCtx, authenticator); err != nil {
			return err
		}
		aliasID, idErr := ids.New()
		if idErr != nil {
			return idErr
		}
		if err := s.opts.Aliases.Create(txCtx, domain.IdentityAlias{
			ID: aliasID, UserID: userID, AuthenticatorID: authenticatorID, Namespace: "global",
			AliasType: "phone", AliasValue: challenge.Identifier, VerifiedAt: now, CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			return err
		}
		if err := s.opts.Challenges.Create(txCtx, ticketChallenge); err != nil {
			return err
		}
		return s.recordAudit(txCtx, auditdomain.AuditEvent{
			ActorType: "application", ActorID: challenge.ApplicationID, ActorIP: input.IP,
			Action: "enrollment.created", TargetType: "user", TargetID: userID, Result: "success", Reason: authn.MethodSMS,
		})
	}); err != nil {
		return EnrollmentResult{}, domain.ErrInternal(err)
	}
	return EnrollmentResult{
		User: user, Authenticator: authenticator, LoginTicket: ticket, LoginTicketExp: ticketChallenge.ExpiresAt,
		RequestID: challenge.RequestID,
	}, nil
}
