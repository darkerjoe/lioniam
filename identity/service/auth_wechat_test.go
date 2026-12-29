// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: identity/service 微信 Web 登录测试
// +----------------------------------------------------------------------
package service

import (
	"context"
	"net/url"
	"testing"
	"time"

	"github.com/darkerjoe/lioniam/identity/authn"
	"github.com/darkerjoe/lioniam/identity/domain"
	"github.com/darkerjoe/lioniam/platform/clock"
)

func TestWeChatWebLogin(t *testing.T) {
	now := time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC)
	userID := "019b0000-0000-7000-8000-000000000081"
	authenticatorID := "019b0000-0000-7000-8000-000000000082"
	provider := domain.AuthProvider{
		ID: "provider-1", Key: "wechat-test", Method: authn.MethodWeChat, Driver: "wechat-test",
		Channel: "web_qr", Enabled: true, Config: []byte(`{}`),
	}
	user, err := domain.NewUser(domain.NewUserParams{
		ID: userID, DisplayName: "WeChat", Status: domain.UserActive, CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	aliases := &fakeAliases{byKey: map[string]domain.IdentityAlias{
		"wechat-op:openid:openid-1": {
			UserID: userID, AuthenticatorID: authenticatorID, Namespace: "wechat-op", AliasType: "openid", AliasValue: "openid-1",
		},
	}}
	registry := authn.NewRegistry()
	if err := registry.Register(&fakeWeChatExchangeDriver{}); err != nil {
		t.Fatal(err)
	}
	sessions := &fakeSessions{byHash: map[string]domain.Session{}, byID: map[string]domain.Session{}}
	svc, err := NewAuthentication(AuthenticationOptions{
		Users: &fakeUsers{byID: map[string]domain.User{userID: user}, byEmail: map[string]string{}},
		Authenticators: &fakeAuthenticators{byID: map[string]domain.Authenticator{
			authenticatorID: {ID: authenticatorID, UserID: userID, Method: authn.MethodWeChat, Driver: "wechat-test", Subject: "openid-1", Status: domain.AuthenticatorActive},
		}},
		Aliases: aliases, Challenges: &smsChallenges{byID: map[string]domain.AuthChallenge{}},
		Providers: &smsProviders{provider: provider}, Sessions: sessions, Tx: fakeTx{}, Audit: &fakeAudit{},
		Registry: registry, Throttle: &fakeThrottle{failures: map[string]int{}, blocked: map[string]bool{}},
		Clock: clock.Fixed{At: now}, OTP: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	start, err := svc.StartWeChatLogin(context.Background(), WeChatStartInput{
		ApplicationID: "019b0000-0000-7000-8000-000000000083", ProviderKey: "wechat-test",
		RequestID: "request-3", RedirectURI: "https://iam.example/v1/auth/wechat/callback",
	})
	if err != nil {
		t.Fatalf("StartWeChatLogin: %v", err)
	}
	parsed, err := url.Parse(start.AuthorizationURL)
	if err != nil {
		t.Fatal(err)
	}
	state := parsed.Query().Get("state")
	result, err := svc.CompleteWeChatLogin(context.Background(), WeChatLoginInput{State: state, Code: "wx-code"})
	if err != nil || result.SessionToken == "" || result.User.ID() != userID {
		t.Fatalf("CompleteWeChatLogin result=%+v err=%v", result, err)
	}
	if len(sessions.byID) != 1 {
		t.Fatalf("sessions = %+v", sessions.byID)
	}
	if _, err := svc.CompleteWeChatLogin(context.Background(), WeChatLoginInput{State: state, Code: "wx-code"}); err == nil {
		t.Fatal("consumed state must be rejected")
	}
}

func TestWeChatWebLoginFailureBranches(t *testing.T) {
	now := time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC)
	provider := domain.AuthProvider{
		ID: "provider-1", Key: "wechat-test", Method: authn.MethodWeChat, Driver: "wechat-test",
		Channel: "web_qr", Enabled: true, Config: []byte(`{}`),
	}
	registry := authn.NewRegistry()
	if err := registry.Register(&fakeWeChatExchangeDriver{}); err != nil {
		t.Fatal(err)
	}
	svc, err := NewAuthentication(AuthenticationOptions{
		Users:          &fakeUsers{byID: map[string]domain.User{}, byEmail: map[string]string{}},
		Authenticators: &fakeAuthenticators{byID: map[string]domain.Authenticator{}},
		Aliases:        &fakeAliases{byKey: map[string]domain.IdentityAlias{}},
		Challenges:     &smsChallenges{byID: map[string]domain.AuthChallenge{}},
		Providers:      &smsProviders{provider: provider}, Sessions: &fakeSessions{byHash: map[string]domain.Session{}, byID: map[string]domain.Session{}},
		Tx: fakeTx{}, Audit: &fakeAudit{}, Registry: registry,
		Throttle: &fakeThrottle{failures: map[string]int{}, blocked: map[string]bool{}},
		Clock:    clock.Fixed{At: now}, OTP: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.StartWeChatLogin(context.Background(), WeChatStartInput{RedirectURI: "https://iam.example/callback"}); err == nil {
		t.Fatal("missing application must fail")
	}
	if _, err := svc.StartWeChatLogin(context.Background(), WeChatStartInput{ApplicationID: "app-1"}); err == nil {
		t.Fatal("missing redirect must fail")
	}
	if _, err := svc.CompleteWeChatLogin(context.Background(), WeChatLoginInput{State: "invalid", Code: "code"}); err == nil {
		t.Fatal("invalid state must fail")
	}
	if _, err := svc.CompleteWeChatLogin(context.Background(), WeChatLoginInput{
		State: "019b0000-0000-7000-8000-000000000091.missing", Code: "code",
	}); err == nil {
		t.Fatal("unknown challenge must fail")
	}
	start, err := svc.StartWeChatLogin(context.Background(), WeChatStartInput{
		ApplicationID: "app-1", ProviderKey: "wechat-test", RequestID: "request-4",
		RedirectURI: "https://iam.example/callback",
	})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := url.Parse(start.AuthorizationURL)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CompleteWeChatLogin(context.Background(), WeChatLoginInput{
		State: parsed.Query().Get("state"), Code: "code",
	}); err == nil {
		t.Fatal("unlinked wechat identity must fail")
	}

	emptyCodeStart, err := svc.StartWeChatLogin(context.Background(), WeChatStartInput{
		ApplicationID: "app-1", ProviderKey: "wechat-test", RedirectURI: "https://iam.example/callback",
	})
	if err != nil {
		t.Fatal(err)
	}
	emptyCodeURL, err := url.Parse(emptyCodeStart.AuthorizationURL)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CompleteWeChatLogin(context.Background(), WeChatLoginInput{
		State: emptyCodeURL.Query().Get("state"), Code: "",
	}); err == nil {
		t.Fatal("empty wechat code must fail")
	}

	wrongTokenStart, err := svc.StartWeChatLogin(context.Background(), WeChatStartInput{
		ApplicationID: "app-1", ProviderKey: "wechat-test", RedirectURI: "https://iam.example/callback",
	})
	if err != nil {
		t.Fatal(err)
	}
	wrongTokenURL, err := url.Parse(wrongTokenStart.AuthorizationURL)
	if err != nil {
		t.Fatal(err)
	}
	wrongState := wrongTokenURL.Query().Get("state") + "x"
	if _, err := svc.CompleteWeChatLogin(context.Background(), WeChatLoginInput{
		State: wrongState, Code: "code",
	}); err == nil {
		t.Fatal("tampered state must fail")
	}
}
