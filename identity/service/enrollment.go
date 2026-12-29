// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: identity/service 应用侧 Enrollment 与登录交接
// +----------------------------------------------------------------------
package service

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"strings"
	"time"

	auditdomain "github.com/darkerjoe/lioniam/audit/domain"
	"github.com/darkerjoe/lioniam/identity/authn"
	"github.com/darkerjoe/lioniam/identity/domain"
	"github.com/darkerjoe/lioniam/platform/crypto"
	"github.com/darkerjoe/lioniam/platform/ids"
)

type EnrollmentPasswordInput struct {
	ApplicationID string
	DisplayName   string
	Identifier    string
	Password      string
	RequestID     string
	IP            string
	UserAgent     string
}

type EnrollmentWeChatInput struct {
	ApplicationID string
	ProviderKey   string
	DisplayName   string
	Code          string
	RequestID     string
	IP            string
	UserAgent     string
}

type EnrollmentResult struct {
	User           domain.User
	Authenticator  domain.Authenticator
	LoginTicket    string
	LoginTicketExp time.Time
	RequestID      string
}

type EnrollmentHandoffInput struct {
	Ticket    string
	RequestID string
	IP        string
	UserAgent string
}

func (s *AuthenticationService) EnrollPassword(ctx context.Context, input EnrollmentPasswordInput) (EnrollmentResult, error) {
	applicationID := strings.TrimSpace(input.ApplicationID)
	if applicationID == "" {
		return EnrollmentResult{}, domain.ErrBadRequest("application_id is required")
	}
	if err := s.methodAllowed(ctx, applicationID, authn.MethodPassword); err != nil {
		return EnrollmentResult{}, err
	}
	identifier := strings.TrimSpace(input.Identifier)
	if identifier == "" || strings.TrimSpace(input.Password) == "" {
		return EnrollmentResult{}, domain.ErrBadRequest("identifier and password are required")
	}
	displayName := strings.TrimSpace(input.DisplayName)
	if displayName == "" {
		return EnrollmentResult{}, domain.ErrBadRequest("display_name is required")
	}
	aliasType := "username"
	lookup := strings.ToLower(identifier)
	email := ""
	if strings.Contains(identifier, "@") {
		normalized, err := normalizeEmail(identifier)
		if err != nil {
			return EnrollmentResult{}, domain.ErrBadRequest("email is invalid")
		}
		aliasType, lookup, email = "email", normalized, normalized
	}
	driver, ok := s.opts.Registry.Get(authn.MethodPassword)
	if !ok {
		return EnrollmentResult{}, domain.ErrUnavailable("password driver is unavailable")
	}
	secretDriver, ok := driver.(authn.SecretDriver)
	if !ok {
		return EnrollmentResult{}, domain.ErrUnavailable("password driver is unavailable")
	}
	passwordHash, err := secretDriver.HashSecret(ctx, input.Password, authn.Provider{Method: authn.MethodPassword, Driver: authn.MethodPassword})
	if err != nil {
		return EnrollmentResult{}, domain.ErrBadRequest("password does not meet policy")
	}
	if _, findErr := s.opts.Aliases.FindByKey(ctx, "global", aliasType, lookup); findErr == nil {
		return EnrollmentResult{}, domain.ErrAuthnConflict
	} else if !errors.Is(findErr, domain.ErrNotFound) {
		return EnrollmentResult{}, domain.ErrInternal(findErr)
	}
	now := s.now()
	userID, err := ids.New()
	if err != nil {
		return EnrollmentResult{}, domain.ErrInternal(err)
	}
	authenticatorID, err := ids.New()
	if err != nil {
		return EnrollmentResult{}, domain.ErrInternal(err)
	}
	user, err := domain.NewUser(domain.NewUserParams{
		ID: userID, Email: email, DisplayName: displayName, Status: domain.UserActive,
		CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		return EnrollmentResult{}, domain.ErrBadRequest(err.Error())
	}
	user = user.RecordCreated(now)
	authenticator := domain.Authenticator{
		ID: authenticatorID, UserID: userID, Method: authn.MethodPassword, Driver: authn.MethodPassword,
		Subject: lookup, Identifier: lookup, SecretHash: passwordHash, Status: domain.AuthenticatorActive,
		Metadata: []byte(`{}`), CreatedAt: now, UpdatedAt: now,
	}
	alias := domain.IdentityAlias{
		ID: "", UserID: userID, AuthenticatorID: authenticatorID, Namespace: "global",
		AliasType: aliasType, AliasValue: lookup, VerifiedAt: now, CreatedAt: now, UpdatedAt: now,
	}
	ticket, challenge, err := s.newEnrollmentTicket(input.ApplicationID, input.RequestID, userID, authn.MethodPassword, authn.MethodPassword, now)
	if err != nil {
		return EnrollmentResult{}, err
	}
	if err := s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
		if err := s.opts.Users.Create(txCtx, user); err != nil {
			return err
		}
		if err := s.enqueueEnrollmentEvents(txCtx, user, applicationID, now); err != nil {
			return err
		}
		if err := s.opts.Authenticators.Create(txCtx, authenticator); err != nil {
			return err
		}
		aliasID, idErr := ids.New()
		if idErr != nil {
			return idErr
		}
		alias.ID = aliasID
		if err := s.opts.Aliases.Create(txCtx, alias); err != nil {
			return err
		}
		if err := s.opts.Challenges.Create(txCtx, challenge); err != nil {
			return err
		}
		return s.recordAudit(txCtx, auditdomain.AuditEvent{
			ActorType: "application", ActorID: input.ApplicationID, ActorIP: input.IP,
			Action: "enrollment.created", TargetType: "user", TargetID: userID, Result: "success",
			Reason: authn.MethodPassword,
		})
	}); err != nil {
		return EnrollmentResult{}, domain.ErrInternal(err)
	}
	return EnrollmentResult{
		User: user, Authenticator: authenticator, LoginTicket: ticket, LoginTicketExp: challenge.ExpiresAt,
		RequestID: input.RequestID,
	}, nil
}

func (s *AuthenticationService) EnrollWeChat(ctx context.Context, input EnrollmentWeChatInput) (EnrollmentResult, error) {
	applicationID := strings.TrimSpace(input.ApplicationID)
	if applicationID == "" {
		return EnrollmentResult{}, domain.ErrBadRequest("application_id is required")
	}
	if strings.TrimSpace(input.DisplayName) == "" {
		return EnrollmentResult{}, domain.ErrBadRequest("display_name is required")
	}
	if strings.TrimSpace(input.Code) == "" {
		return EnrollmentResult{}, domain.ErrBadRequest("wechat code is required")
	}
	provider, configured, driver, err := s.resolveProvider(ctx, applicationID, authn.MethodWeChat, input.ProviderKey)
	if err != nil {
		return EnrollmentResult{}, err
	}
	exchange, ok := driver.(authn.CodeExchangeDriver)
	if !ok {
		return EnrollmentResult{}, domain.ErrUnavailable("wechat code exchange is unavailable")
	}
	identity, err := exchange.ExchangeCode(ctx, authn.CodeExchangeRequest{Provider: configured, Code: input.Code})
	if err != nil {
		if errors.Is(err, authn.ErrInvalidCredentials) {
			return EnrollmentResult{}, domain.ErrInvalidCredentials()
		}
		return EnrollmentResult{}, domain.ErrUnavailable("wechat verification failed")
	}
	for _, item := range identity.Aliases {
		if _, findErr := s.opts.Aliases.FindByKey(ctx, item.Namespace, item.Type, item.Value); findErr == nil {
			return EnrollmentResult{}, domain.ErrAuthnConflict
		} else if !errors.Is(findErr, domain.ErrNotFound) {
			return EnrollmentResult{}, domain.ErrInternal(findErr)
		}
	}
	now := s.now()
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
	metadata, err := json.Marshal(identity.Claims)
	if err != nil {
		return EnrollmentResult{}, domain.ErrInternal(err)
	}
	authenticator := domain.Authenticator{
		ID: authenticatorID, UserID: userID, Method: authn.MethodWeChat, Driver: provider.Driver,
		ProviderID: provider.ID, Subject: identity.Subject, Identifier: identity.Identifier,
		Status: domain.AuthenticatorActive, Metadata: metadata, CreatedAt: now, UpdatedAt: now,
	}
	ticket, challenge, err := s.newEnrollmentTicket(applicationID, input.RequestID, userID, authn.MethodWeChat, provider.Driver, now)
	if err != nil {
		return EnrollmentResult{}, err
	}
	if err := s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
		if err := s.opts.Users.Create(txCtx, user); err != nil {
			return err
		}
		if err := s.enqueueEnrollmentEvents(txCtx, user, applicationID, now); err != nil {
			return err
		}
		if err := s.opts.Authenticators.Create(txCtx, authenticator); err != nil {
			return err
		}
		for _, item := range identity.Aliases {
			aliasID, idErr := ids.New()
			if idErr != nil {
				return idErr
			}
			if err := s.opts.Aliases.Create(txCtx, domain.IdentityAlias{
				ID: aliasID, UserID: userID, AuthenticatorID: authenticatorID, Namespace: item.Namespace,
				AliasType: item.Type, AliasValue: item.Value, VerifiedAt: now, CreatedAt: now, UpdatedAt: now,
			}); err != nil {
				return err
			}
		}
		if err := s.opts.Challenges.Create(txCtx, challenge); err != nil {
			return err
		}
		return s.recordAudit(txCtx, auditdomain.AuditEvent{
			ActorType: "application", ActorID: input.ApplicationID, ActorIP: input.IP,
			Action: "enrollment.created", TargetType: "user", TargetID: userID, Result: "success",
			Reason: authn.MethodWeChat,
		})
	}); err != nil {
		if errors.Is(err, domain.ErrAuthnConflict) {
			return EnrollmentResult{}, domain.ErrAuthnConflict
		}
		return EnrollmentResult{}, domain.ErrInternal(err)
	}
	return EnrollmentResult{
		User: user, Authenticator: authenticator, LoginTicket: ticket, LoginTicketExp: challenge.ExpiresAt,
		RequestID: input.RequestID,
	}, nil
}

func (s *AuthenticationService) CompleteEnrollmentHandoff(ctx context.Context, input EnrollmentHandoffInput) (LoginResult, error) {
	challengeID, token, ok := parseHandoffTicket(input.Ticket)
	if !ok {
		return LoginResult{}, domain.ErrInvalidCredentials()
	}
	challenge, err := s.opts.Challenges.FindByID(ctx, challengeID)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return LoginResult{}, domain.ErrInvalidCredentials()
		}
		return LoginResult{}, domain.ErrInternal(err)
	}
	now := s.now()
	if challenge.Purpose != "enrollment_login" || challenge.ConsumedAt != nil || !challenge.ExpiresAt.After(now) {
		return LoginResult{}, domain.ErrInvalidCredentials()
	}
	if challenge.RequestID != "" && challenge.RequestID != strings.TrimSpace(input.RequestID) {
		return LoginResult{}, domain.ErrInvalidCredentials()
	}
	if subtle.ConstantTimeCompare([]byte(crypto.HashToken(token)), []byte(challenge.ChallengeHash)) != 1 {
		return LoginResult{}, domain.ErrInvalidCredentials()
	}
	if err := s.opts.Challenges.Consume(ctx, challenge.ID, now); err != nil {
		return LoginResult{}, domain.ErrInvalidCredentials()
	}
	user, err := s.opts.Users.FindByID(ctx, challenge.UserID)
	if err != nil {
		return LoginResult{}, domain.ErrInternal(err)
	}
	if user.Status() != domain.UserActive {
		return LoginResult{}, domain.ErrInvalidCredentials()
	}
	user, sessionToken, err := s.issueSession(ctx, user, challenge.Method, challenge.Driver, input.IP, input.UserAgent, now)
	if err != nil {
		return LoginResult{}, err
	}
	return LoginResult{User: user, SessionToken: sessionToken, RequestID: challenge.RequestID, ApplicationID: challenge.ApplicationID}, nil
}

func (s *AuthenticationService) newEnrollmentTicket(
	applicationID, requestID, userID, method, provider string,
	now time.Time,
) (string, domain.AuthChallenge, error) {
	token, err := crypto.RandomToken()
	if err != nil {
		return "", domain.AuthChallenge{}, domain.ErrInternal(err)
	}
	challengeID, err := ids.New()
	if err != nil {
		return "", domain.AuthChallenge{}, domain.ErrInternal(err)
	}
	expires := now.Add(s.opts.OTP)
	challenge := domain.AuthChallenge{
		ID: challengeID, Purpose: "enrollment_login", Method: method, Driver: provider,
		ApplicationID: applicationID, RequestID: requestID, UserID: userID,
		ChallengeHash: crypto.HashToken(token), Attempts: 0, MaxAttempts: 1,
		ExpiresAt: expires, Metadata: []byte(`{}`), CreatedAt: now, UpdatedAt: now,
	}
	return challengeID + "." + token, challenge, nil
}

func parseHandoffTicket(ticket string) (string, string, bool) {
	parts := strings.Split(strings.TrimSpace(ticket), ".")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", false
	}
	return parts[0], parts[1], true
}

func (s *AuthenticationService) enqueueEnrollmentEvents(ctx context.Context, user domain.User, actor string, now time.Time) error {
	if s.opts.Outbox == nil {
		return nil
	}
	for _, domainEvent := range user.Events() {
		eventType := domainEvent.GetName()
		if typed, ok := domainEvent.(domain.UserEvent); ok {
			eventType = typed.OutboxEventType()
		}
		eventID, err := ids.New()
		if err != nil {
			return err
		}
		payload, err := json.Marshal(userOutboxPayload{
			Name: domainEvent.GetName(), OccurredOn: domainEvent.GetOccurredOn(),
			ActorUserID: actor, Data: domainEvent.GetAttr(),
		})
		if err != nil {
			return err
		}
		availableAt := domainEvent.GetOccurredOn()
		if availableAt.IsZero() {
			availableAt = now
		}
		if err := s.opts.Outbox.Enqueue(ctx, auditdomain.OutboxEvent{
			ID: eventID, EventType: eventType, AggregateType: "user", AggregateID: user.ID(),
			Payload: payload, AvailableAt: availableAt,
		}); err != nil {
			return err
		}
	}
	return nil
}
