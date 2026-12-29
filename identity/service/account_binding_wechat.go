// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: identity/service 已登录用户绑定微信认证器
// +----------------------------------------------------------------------
package service

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"strings"

	auditdomain "github.com/darkerjoe/lioniam/audit/domain"
	"github.com/darkerjoe/lioniam/identity/authn"
	"github.com/darkerjoe/lioniam/identity/domain"
	"github.com/darkerjoe/lioniam/platform/crypto"
	"github.com/darkerjoe/lioniam/platform/ids"
)

type WeChatBindingStartInput struct {
	UserID      string
	ProviderKey string
	RedirectURI string
	IP          string
}

type WeChatBindingCompleteInput struct {
	UserID string
	State  string
	Code   string
	IP     string
}

func (s *AuthenticationService) StartWeChatBinding(ctx context.Context, input WeChatBindingStartInput) (WeChatStartResult, error) {
	userID := strings.TrimSpace(input.UserID)
	if userID == "" || strings.TrimSpace(input.RedirectURI) == "" {
		return WeChatStartResult{}, domain.ErrBadRequest("user and redirect_uri are required")
	}
	user, err := s.opts.Users.FindByID(ctx, userID)
	if err != nil || user.Status() != domain.UserActive {
		return WeChatStartResult{}, domain.ErrInvalidCredentials()
	}
	provider, configured, driver, err := s.resolveProvider(ctx, "", authn.MethodWeChat, input.ProviderKey)
	if err != nil {
		return WeChatStartResult{}, err
	}
	redirectDriver, ok := driver.(authn.RedirectDriver)
	if !ok {
		return WeChatStartResult{}, domain.ErrUnavailable("wechat redirect is unavailable")
	}
	now := s.now()
	token, err := crypto.RandomToken()
	if err != nil {
		return WeChatStartResult{}, domain.ErrInternal(err)
	}
	challengeID, err := ids.New()
	if err != nil {
		return WeChatStartResult{}, domain.ErrInternal(err)
	}
	state := challengeID + "." + token
	challenge := domain.AuthChallenge{
		ID: challengeID, Purpose: "bind", Method: authn.MethodWeChat, Driver: provider.Driver,
		ProviderID: provider.ID, UserID: userID, ChallengeHash: crypto.HashToken(token),
		MaxAttempts: 1, ExpiresAt: now.Add(s.opts.OTP),
		Metadata: []byte(`{}`), CreatedAt: now, UpdatedAt: now,
	}
	authorizationURL, err := redirectDriver.AuthorizationURL(ctx, authn.RedirectRequest{
		Provider: configured, RedirectURI: input.RedirectURI, State: state,
	})
	if err != nil {
		return WeChatStartResult{}, domain.ErrUnavailable("wechat authorization is unavailable")
	}
	if err := s.opts.Challenges.Create(ctx, challenge); err != nil {
		return WeChatStartResult{}, domain.ErrInternal(err)
	}
	return WeChatStartResult{AuthorizationURL: authorizationURL, ChallengeID: challengeID, ExpiresAt: challenge.ExpiresAt}, nil
}

func (s *AuthenticationService) CompleteWeChatBinding(ctx context.Context, input WeChatBindingCompleteInput) (domain.Authenticator, error) {
	userID := strings.TrimSpace(input.UserID)
	challengeID, token, ok := parseHandoffTicket(input.State)
	if !ok || userID == "" {
		return domain.Authenticator{}, domain.ErrInvalidCredentials()
	}
	challenge, err := s.opts.Challenges.FindByID(ctx, challengeID)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return domain.Authenticator{}, domain.ErrInvalidCredentials()
		}
		return domain.Authenticator{}, domain.ErrInternal(err)
	}
	now := s.now()
	if challenge.Purpose != "bind" || challenge.Method != authn.MethodWeChat || challenge.UserID != userID ||
		challenge.ConsumedAt != nil || !challenge.ExpiresAt.After(now) ||
		challenge.Attempts >= challenge.MaxAttempts {
		return domain.Authenticator{}, domain.ErrInvalidCredentials()
	}
	if subtle.ConstantTimeCompare([]byte(crypto.HashToken(token)), []byte(challenge.ChallengeHash)) != 1 {
		return domain.Authenticator{}, domain.ErrInvalidCredentials()
	}
	if strings.TrimSpace(input.Code) == "" {
		return domain.Authenticator{}, domain.ErrBadRequest("wechat code is required")
	}
	if err := s.opts.Challenges.Consume(ctx, challenge.ID, now); err != nil {
		return domain.Authenticator{}, domain.ErrInvalidCredentials()
	}
	provider, err := s.opts.Providers.FindByID(ctx, challenge.ProviderID)
	if err != nil {
		return domain.Authenticator{}, domain.ErrUnavailable("authentication provider is unavailable")
	}
	_, configured, driver, err := s.resolveProvider(ctx, "", authn.MethodWeChat, provider.Key)
	if err != nil {
		return domain.Authenticator{}, err
	}
	exchange, ok := driver.(authn.CodeExchangeDriver)
	if !ok {
		return domain.Authenticator{}, domain.ErrUnavailable("wechat code exchange is unavailable")
	}
	identity, err := exchange.ExchangeCode(ctx, authn.CodeExchangeRequest{Provider: configured, Code: input.Code})
	if err != nil {
		if errors.Is(err, authn.ErrInvalidCredentials) {
			return domain.Authenticator{}, domain.ErrInvalidCredentials()
		}
		return domain.Authenticator{}, domain.ErrUnavailable("wechat verification failed")
	}
	user, err := s.opts.Users.FindByID(ctx, userID)
	if err != nil || user.Status() != domain.UserActive {
		return domain.Authenticator{}, domain.ErrInvalidCredentials()
	}
	for _, alias := range identity.Aliases {
		if strings.TrimSpace(alias.Namespace) == "" || strings.TrimSpace(alias.Type) == "" || strings.TrimSpace(alias.Value) == "" {
			continue
		}
		if _, findErr := s.opts.Aliases.FindByKey(ctx, alias.Namespace, alias.Type, alias.Value); findErr == nil {
			return domain.Authenticator{}, domain.ErrAuthnConflict
		} else if !errors.Is(findErr, domain.ErrNotFound) {
			return domain.Authenticator{}, domain.ErrInternal(findErr)
		}
	}
	authenticatorID, err := ids.New()
	if err != nil {
		return domain.Authenticator{}, domain.ErrInternal(err)
	}
	metadata, _ := json.Marshal(map[string]string{"channel": identity.Channel})
	authenticator := domain.Authenticator{
		ID: authenticatorID, UserID: user.ID(), Method: authn.MethodWeChat, Driver: provider.Driver,
		ProviderID: provider.ID, Subject: identity.Subject, Identifier: identity.Identifier,
		VerifiedAt: &now, Status: domain.AuthenticatorActive, Metadata: metadata, CreatedAt: now, UpdatedAt: now,
	}
	if err := s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
		if err := s.opts.Authenticators.Create(txCtx, authenticator); err != nil {
			return err
		}
		for _, item := range identity.Aliases {
			if strings.TrimSpace(item.Namespace) == "" || strings.TrimSpace(item.Type) == "" || strings.TrimSpace(item.Value) == "" {
				continue
			}
			aliasID, idErr := ids.New()
			if idErr != nil {
				return idErr
			}
			if err := s.opts.Aliases.Create(txCtx, domain.IdentityAlias{
				ID: aliasID, UserID: user.ID(), AuthenticatorID: authenticatorID,
				Namespace: item.Namespace, AliasType: item.Type, AliasValue: item.Value,
				VerifiedAt: now, CreatedAt: now, UpdatedAt: now,
			}); err != nil {
				return err
			}
		}
		return s.recordAudit(txCtx, auditdomain.AuditEvent{
			ActorType: "user", ActorID: user.ID(), ActorIP: input.IP, Action: "authenticator.bound",
			TargetType: "authenticator", TargetID: authenticatorID, Result: "success", Reason: authn.MethodWeChat,
		})
	}); err != nil {
		if errors.Is(err, domain.ErrAuthnConflict) {
			return domain.Authenticator{}, domain.ErrAuthnConflict
		}
		return domain.Authenticator{}, domain.ErrInternal(err)
	}
	return authenticator, nil
}
