// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: identity/service 管理员创建密码用户与邀请激活
// +----------------------------------------------------------------------
package service

import (
	"context"
	"errors"
	"strings"
	"unicode/utf8"

	auditdomain "github.com/darkerjoe/lioniam/audit/domain"
	"github.com/darkerjoe/lioniam/identity/authn"
	"github.com/darkerjoe/lioniam/identity/domain"
	"github.com/darkerjoe/lioniam/platform/crypto"
	"github.com/darkerjoe/lioniam/platform/ids"
	tenancydomain "github.com/darkerjoe/lioniam/tenancy/domain"
)

func (s *AuthenticationService) BootstrapPasswordUser(ctx context.Context, email, displayName, password string) (domain.User, error) {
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
	driver, ok := s.opts.Registry.Get(authn.MethodPassword)
	secretDriver, ok := driver.(authn.SecretDriver)
	if !ok {
		return domain.User{}, domain.ErrUnavailable("password driver is unavailable")
	}
	passwordHash, err := secretDriver.HashSecret(ctx, password, authn.Provider{})
	if err != nil {
		return domain.User{}, domain.ErrInternal(err)
	}
	now := s.now()
	userID, err := ids.New()
	if err != nil {
		return domain.User{}, domain.ErrInternal(err)
	}
	authenticatorID, err := ids.New()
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
	authenticator := domain.Authenticator{
		ID: authenticatorID, UserID: userID, Method: authn.MethodPassword, Driver: authn.MethodPassword,
		Subject: normalized, Identifier: normalized, VerifiedAt: &now, SecretHash: passwordHash,
		Status: domain.AuthenticatorActive, Metadata: []byte(`{}`), CreatedAt: now, UpdatedAt: now,
	}
	if err := s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
		if err := s.opts.Users.Create(txCtx, user); err != nil {
			return err
		}
		if err := s.enqueueEnrollmentEvents(txCtx, user, "system", now); err != nil {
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
			AliasType: "email", AliasValue: normalized, VerifiedAt: now, CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			return err
		}
		return s.recordAudit(txCtx, auditdomain.AuditEvent{
			ActorType: "system", Action: "user.bootstrapped", TargetType: "user", TargetID: userID, Result: "success",
		})
	}); err != nil {
		return domain.User{}, domain.ErrInternal(err)
	}
	return user, nil
}

func (s *AuthenticationService) ActivateInvitation(ctx context.Context, rawToken, password string) error {
	if err := crypto.ValidatePassword(password); err != nil {
		return domain.ErrBadRequest(err.Error())
	}
	if s.opts.Invitations == nil {
		return domain.ErrTokenInvalid()
	}
	now := s.now()
	tokenHash := crypto.HashToken(rawToken)
	invitation, err := s.opts.Invitations.FindPendingByTokenHash(ctx, tokenHash, now)
	if err != nil {
		if errors.Is(err, tenancydomain.ErrNotFound) {
			return domain.ErrTokenInvalid()
		}
		return domain.ErrInternal(err)
	}
	if _, err := s.opts.Users.FindByEmail(ctx, invitation.Email); err == nil {
		return domain.ErrEmailConflict()
	} else if !errors.Is(err, domain.ErrNotFound) {
		return domain.ErrInternal(err)
	}
	driver, ok := s.opts.Registry.Get(authn.MethodPassword)
	secretDriver, ok := driver.(authn.SecretDriver)
	if !ok {
		return domain.ErrUnavailable("password driver is unavailable")
	}
	passwordHash, err := secretDriver.HashSecret(ctx, password, authn.Provider{})
	if err != nil {
		return domain.ErrInternal(err)
	}
	userID, err := ids.New()
	if err != nil {
		return domain.ErrInternal(err)
	}
	authenticatorID, err := ids.New()
	if err != nil {
		return domain.ErrInternal(err)
	}
	user, err := domain.NewUser(domain.NewUserParams{
		ID: userID, Email: invitation.Email, EmailVerifiedAt: &now,
		DisplayName: displayNameFromEmail(invitation.Email), Status: domain.UserActive,
		CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		return domain.ErrInternal(err)
	}
	user = user.RecordCreated(now)
	authenticator := domain.Authenticator{
		ID: authenticatorID, UserID: userID, Method: authn.MethodPassword, Driver: authn.MethodPassword,
		Subject: invitation.Email, Identifier: invitation.Email, VerifiedAt: &now, SecretHash: passwordHash,
		Status: domain.AuthenticatorActive, Metadata: []byte(`{}`), CreatedAt: now, UpdatedAt: now,
	}
	if err := s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
		if err := s.opts.Users.Create(txCtx, user); err != nil {
			return err
		}
		if err := s.enqueueEnrollmentEvents(txCtx, user, userID, now); err != nil {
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
			AliasType: "email", AliasValue: invitation.Email, VerifiedAt: now, CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			return err
		}
		if err := s.opts.Invitations.AcceptInvitation(txCtx, invitation, userID, now); err != nil {
			if errors.Is(err, tenancydomain.ErrNotFound) {
				return domain.ErrTokenInvalid()
			}
			return err
		}
		return s.recordAudit(txCtx, auditdomain.AuditEvent{
			TenantID: invitation.TenantID, ActorType: "user", ActorID: userID,
			Action: "invitation.accepted", TargetType: "invitation", TargetID: invitation.ID, Result: "success",
		})
	}); err != nil {
		return domain.ErrInternal(err)
	}
	return nil
}
