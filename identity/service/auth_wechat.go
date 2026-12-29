// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: identity/service 微信 Web 跳转登录与回调
// +----------------------------------------------------------------------
package service

import (
	"context"
	"crypto/subtle"
	"errors"
	"strings"
	"time"

	"github.com/darkerjoe/lioniam/identity/authn"
	"github.com/darkerjoe/lioniam/identity/domain"
	"github.com/darkerjoe/lioniam/platform/crypto"
	"github.com/darkerjoe/lioniam/platform/ids"
)

type WeChatStartInput struct {
	ApplicationID string
	ProviderKey   string
	RequestID     string
	RedirectURI   string
	IP            string
}

type WeChatStartResult struct {
	AuthorizationURL string
	ChallengeID      string
	ExpiresAt        time.Time
}

type WeChatLoginInput struct {
	State     string
	Code      string
	IP        string
	UserAgent string
}

func (s *AuthenticationService) StartWeChatLogin(ctx context.Context, input WeChatStartInput) (WeChatStartResult, error) {
	if strings.TrimSpace(input.ApplicationID) == "" {
		return WeChatStartResult{}, domain.ErrBadRequest("application_id is required")
	}
	if strings.TrimSpace(input.RedirectURI) == "" {
		return WeChatStartResult{}, domain.ErrBadRequest("redirect_uri is required")
	}
	provider, configured, driver, err := s.resolveProvider(ctx, input.ApplicationID, authn.MethodWeChat, input.ProviderKey)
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
	expires := now.Add(s.opts.OTP)
	challenge := domain.AuthChallenge{
		ID: challengeID, Purpose: "login", Method: authn.MethodWeChat, Driver: provider.Driver,
		ProviderID: provider.ID, ApplicationID: input.ApplicationID, RequestID: input.RequestID,
		ChallengeHash: crypto.HashToken(token), Attempts: 0, MaxAttempts: 1,
		ExpiresAt: expires, Metadata: []byte(`{}`), CreatedAt: now, UpdatedAt: now,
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
	return WeChatStartResult{AuthorizationURL: authorizationURL, ChallengeID: challengeID, ExpiresAt: expires}, nil
}

func (s *AuthenticationService) CompleteWeChatLogin(ctx context.Context, input WeChatLoginInput) (LoginResult, error) {
	challengeID, token, ok := parseHandoffTicket(input.State)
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
	if challenge.Purpose != "login" || challenge.Method != authn.MethodWeChat ||
		challenge.ConsumedAt != nil || !challenge.ExpiresAt.After(now) ||
		challenge.Attempts >= challenge.MaxAttempts {
		return LoginResult{}, domain.ErrInvalidCredentials()
	}
	if subtle.ConstantTimeCompare([]byte(crypto.HashToken(token)), []byte(challenge.ChallengeHash)) != 1 {
		return LoginResult{}, domain.ErrInvalidCredentials()
	}
	if strings.TrimSpace(input.Code) == "" {
		return LoginResult{}, domain.ErrBadRequest("wechat code is required")
	}
	if err := s.opts.Challenges.Consume(ctx, challenge.ID, now); err != nil {
		return LoginResult{}, domain.ErrInvalidCredentials()
	}
	provider, err := s.opts.Providers.FindByID(ctx, challenge.ProviderID)
	if err != nil {
		return LoginResult{}, domain.ErrUnavailable("authentication provider is unavailable")
	}
	_, configured, driver, err := s.resolveProvider(ctx, challenge.ApplicationID, authn.MethodWeChat, provider.Key)
	if err != nil {
		return LoginResult{}, err
	}
	exchange, ok := driver.(authn.CodeExchangeDriver)
	if !ok {
		return LoginResult{}, domain.ErrUnavailable("wechat code exchange is unavailable")
	}
	identity, err := exchange.ExchangeCode(ctx, authn.CodeExchangeRequest{Provider: configured, Code: input.Code})
	if err != nil {
		if errors.Is(err, authn.ErrInvalidCredentials) {
			return LoginResult{}, domain.ErrInvalidCredentials()
		}
		return LoginResult{}, domain.ErrUnavailable("wechat verification failed")
	}
	user, err := s.findUserByAliases(ctx, identity.Aliases)
	if err != nil {
		return LoginResult{}, err
	}
	if user.Status() != domain.UserActive {
		return LoginResult{}, domain.ErrInvalidCredentials()
	}
	user, sessionToken, err := s.issueSession(ctx, user, authn.MethodWeChat, provider.Key, input.IP, input.UserAgent, now)
	if err != nil {
		return LoginResult{}, err
	}
	return LoginResult{User: user, SessionToken: sessionToken, RequestID: challenge.RequestID, ApplicationID: challenge.ApplicationID}, nil
}

func (s *AuthenticationService) findUserByAliases(ctx context.Context, aliases []authn.IdentityAlias) (domain.User, error) {
	for _, item := range aliases {
		alias, err := s.opts.Aliases.FindByKey(ctx, item.Namespace, item.Type, item.Value)
		if err != nil {
			if errors.Is(err, domain.ErrNotFound) {
				continue
			}
			return domain.User{}, domain.ErrInternal(err)
		}
		if strings.TrimSpace(alias.UserID) == "" {
			continue
		}
		user, findErr := s.opts.Users.FindByID(ctx, alias.UserID)
		if findErr != nil {
			if errors.Is(findErr, domain.ErrNotFound) {
				continue
			}
			return domain.User{}, domain.ErrInternal(findErr)
		}
		return user, nil
	}
	return domain.User{}, domain.ErrInvalidCredentials()
}
