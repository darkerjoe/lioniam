// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: 用户与注册申请管理用例（M4）
// +----------------------------------------------------------------------
package service

import (
	"context"
	"strings"
	"time"
	"unicode/utf8"

	auditdomain "github.com/darkerjoe/lioniam/audit/domain"
	"github.com/darkerjoe/lioniam/identity/domain"
	"github.com/google/uuid"
)

type UpdateUserProfileInput struct {
	DisplayName   *string
	Locale        *string
	Timezone      *string
	ProfileClaims []byte
}

func (s *AuthService) UpdateUserProfile(ctx context.Context, userID, actorUserID string, input UpdateUserProfileInput) (domain.User, error) {
	if _, err := uuid.Parse(userID); err != nil {
		return domain.User{}, domain.ErrNotFound
	}
	var displayName, locale, timezone string
	if input.DisplayName != nil {
		displayName = strings.TrimSpace(*input.DisplayName)
		if count := utf8.RuneCountInString(displayName); count < 1 || count > 100 {
			return domain.User{}, domain.ErrBadRequest("display name must be 1-100 characters")
		}
	}
	if input.Locale != nil {
		locale = strings.TrimSpace(*input.Locale)
		if !validLocale(locale) {
			return domain.User{}, domain.ErrBadRequest("locale must be a BCP 47 language tag")
		}
	}
	if input.Timezone != nil {
		timezone = strings.TrimSpace(*input.Timezone)
		if timezone != "" {
			if _, err := time.LoadLocation(timezone); err != nil {
				return domain.User{}, domain.ErrBadRequest("timezone must be a valid IANA timezone")
			}
		}
	}
	var profileClaims domain.ProfileClaims
	profileClaimsSet := false
	if input.ProfileClaims != nil {
		parsed, err := domain.ParseProfileClaims(input.ProfileClaims)
		if err != nil {
			return domain.User{}, domain.ErrBadRequest(err.Error())
		}
		profileClaims = parsed
		profileClaimsSet = true
	}
	now := s.now()
	var updated domain.User
	if err := s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
		user, err := s.opts.Users.FindByID(txCtx, userID)
		if err != nil {
			return err
		}
		update := domain.UserProfileUpdate{UpdatedAt: now}
		if input.DisplayName != nil {
			update.DisplayName = &displayName
		}
		if input.Locale != nil {
			update.Locale = &locale
		}
		if input.Timezone != nil {
			update.Timezone = &timezone
		}
		if profileClaimsSet {
			update.ProfileClaims = &profileClaims
		}
		updatedUser, err := user.UpdateProfile(update)
		if err != nil {
			return err
		}
		if err := s.opts.Users.Update(txCtx, updatedUser); err != nil {
			return err
		}
		if err := s.enqueueUserEvents(txCtx, updatedUser, actorUserID); err != nil {
			return err
		}
		updated = updatedUser
		return s.recordAudit(txCtx, auditdomain.AuditEvent{
			ActorType: "user", ActorID: actorUserID, Action: "user.profile.updated",
			TargetType: "user", TargetID: updatedUser.ID(), Result: "success",
		})
	}); err != nil {
		return domain.User{}, err
	}
	return updated, nil
}

func validLocale(locale string) bool {
	if locale == "" {
		return true
	}
	if len(locale) > 35 {
		return false
	}
	for i, r := range locale {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') {
			continue
		}
		if i > 0 && ((r >= '0' && r <= '9') || r == '-') {
			continue
		}
		return false
	}
	return true
}

func (s *AuthService) ListUsers(ctx context.Context, query, status string, limit, offset int) ([]domain.User, int64, error) {
	query = strings.TrimSpace(query)
	status = strings.TrimSpace(status)
	switch status {
	case "", string(domain.UserPending), string(domain.UserActive), string(domain.UserDisabled),
		string(domain.UserPendingDeletion), string(domain.UserDeleted):
	default:
		return nil, 0, domain.ErrBadRequest("invalid user status")
	}
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}
	return s.opts.Users.List(ctx, query, status, limit, offset)
}

func (s *AuthService) GetUser(ctx context.Context, userID string) (domain.User, error) {
	if _, err := uuid.Parse(userID); err != nil {
		return domain.User{}, domain.ErrNotFound
	}
	return s.opts.Users.FindByID(ctx, userID)
}

func (s *AuthService) DisableUser(ctx context.Context, targetUserID, actorUserID string) error {
	now := s.now()
	return s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
		user, err := s.opts.Users.FindByID(txCtx, targetUserID)
		if err != nil {
			return err
		}
		if user.Status() == domain.UserPendingDeletion || user.Status() == domain.UserDeleted {
			return domain.ErrForbidden("user cannot be disabled in the current status")
		}
		if user.Status() == domain.UserDisabled {
			return nil
		}
		user, err = user.Disable(now)
		if err != nil {
			return err
		}
		if err := s.opts.Users.Update(txCtx, user); err != nil {
			return err
		}
		if err := s.enqueueUserEvents(txCtx, user, actorUserID); err != nil {
			return err
		}
		if err := s.opts.Sessions.RevokeByUserID(txCtx, user.ID(), "user_disabled", now); err != nil {
			return err
		}
		if s.opts.RefreshTokens != nil {
			if err := s.opts.RefreshTokens.RevokeByUserID(txCtx, user.ID(), "user_disabled", now); err != nil {
				return err
			}
		}
		return s.recordAudit(txCtx, auditdomain.AuditEvent{
			ActorType: "user", ActorID: actorUserID, Action: "user.disabled",
			TargetType: "user", TargetID: user.ID(), Result: "success",
		})
	})
}

func (s *AuthService) EnableUser(ctx context.Context, targetUserID, actorUserID string) error {
	now := s.now()
	return s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
		user, err := s.opts.Users.FindByID(txCtx, targetUserID)
		if err != nil {
			return err
		}
		if user.Status() == domain.UserPendingDeletion || user.Status() == domain.UserDeleted {
			return domain.ErrForbidden("user cannot be enabled in the current status")
		}
		if user.Status() == domain.UserActive {
			return nil
		}
		if user.Status() != domain.UserDisabled {
			return domain.ErrForbidden("user is not disabled")
		}
		user, err = user.Enable(now)
		if err != nil {
			return err
		}
		if err := s.opts.Users.Update(txCtx, user); err != nil {
			return err
		}
		if err := s.enqueueUserEvents(txCtx, user, actorUserID); err != nil {
			return err
		}
		return s.recordAudit(txCtx, auditdomain.AuditEvent{
			ActorType: "user", ActorID: actorUserID, Action: "user.enabled",
			TargetType: "user", TargetID: user.ID(), Result: "success",
		})
	})
}

func (s *AuthService) RequestUserDeletion(ctx context.Context, targetUserID, actorUserID string) error {
	now := s.now()
	return s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
		user, err := s.opts.Users.FindByID(txCtx, targetUserID)
		if err != nil {
			return err
		}
		if user.Status() == domain.UserPendingDeletion || user.Status() == domain.UserDeleted {
			return nil
		}
		user, err = user.RequestDeletion(now)
		if err != nil {
			return err
		}
		if err := s.opts.Users.Update(txCtx, user); err != nil {
			return err
		}
		if err := s.enqueueUserEvents(txCtx, user, actorUserID); err != nil {
			return err
		}
		if err := s.opts.Sessions.RevokeByUserID(txCtx, user.ID(), "user_deletion_requested", now); err != nil {
			return err
		}
		if s.opts.RefreshTokens != nil {
			if err := s.opts.RefreshTokens.RevokeByUserID(txCtx, user.ID(), "user_deletion_requested", now); err != nil {
				return err
			}
		}
		return s.recordAudit(txCtx, auditdomain.AuditEvent{
			ActorType: "user", ActorID: actorUserID, Action: "user.deletion_requested",
			TargetType: "user", TargetID: user.ID(), Result: "success",
		})
	})
}

func (s *AuthService) ListRegistrationRequests(ctx context.Context, status, tenantID string, limit, offset int) ([]domain.RegistrationRequest, int64, error) {
	switch domain.RegistrationStatus(status) {
	case "", domain.RegistrationPendingEmailVerification, domain.RegistrationPendingReview,
		domain.RegistrationApprovedPendingActivation, domain.RegistrationCompleted,
		domain.RegistrationRejected, domain.RegistrationCancelled, domain.RegistrationExpired:
	default:
		return nil, 0, domain.ErrBadRequest("invalid registration status")
	}
	if tenantID != "" {
		if _, err := uuid.Parse(tenantID); err != nil {
			return nil, 0, domain.ErrBadRequest("invalid tenant_id")
		}
	}
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}
	return s.opts.Registrations.List(ctx, status, tenantID, limit, offset)
}

func (s *AuthService) GetRegistrationRequest(ctx context.Context, requestID string) (domain.RegistrationRequest, error) {
	if _, err := uuid.Parse(requestID); err != nil {
		return domain.RegistrationRequest{}, domain.ErrNotFound
	}
	return s.opts.Registrations.FindByID(ctx, requestID)
}
