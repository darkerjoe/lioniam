// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: identity/service 微信绑定失败分支
// +----------------------------------------------------------------------
package service

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/darkerjoe/lioniam/identity/authn"
	"github.com/darkerjoe/lioniam/identity/domain"
	"github.com/darkerjoe/lioniam/platform/clock"
)

type fakeWeChatPlainDriver struct{}

func (d *fakeWeChatPlainDriver) Key() string                         { return "wechat-plain" }
func (d *fakeWeChatPlainDriver) ValidateConfig(authn.Provider) error { return nil }

type fakeWeChatRedirectOnlyDriver struct{}

func (d *fakeWeChatRedirectOnlyDriver) Key() string                         { return "wechat-redirect" }
func (d *fakeWeChatRedirectOnlyDriver) ValidateConfig(authn.Provider) error { return nil }
func (d *fakeWeChatRedirectOnlyDriver) AuthorizationURL(_ context.Context, req authn.RedirectRequest) (string, error) {
	return "https://wechat.example/authorize?state=" + url.QueryEscape(req.State), nil
}

type wechatBindingFixture struct {
	svc            *AuthenticationService
	users          *fakeUsers
	authenticators *fakeAuthenticators
	aliases        *fakeAliases
	challenges     *smsChallenges
	providers      *smsProviders
	audit          *fakeAudit
	registry       *authn.Registry
	driver         *fakeWeChatExchangeDriver
	provider       domain.AuthProvider
	userID         string
}

func newWeChatBindingFixture(t *testing.T, now time.Time) *wechatBindingFixture {
	t.Helper()
	userID := "019b0000-0000-7000-8000-000000001501"
	user, err := domain.NewUser(domain.NewUserParams{
		ID: userID, DisplayName: "WeChat Failure", Status: domain.UserActive, CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	provider := domain.AuthProvider{
		ID: "provider-1", Key: "wechat-test", Method: authn.MethodWeChat, Driver: "wechat-test",
		Channel: "web_qr", Enabled: true, Config: []byte(`{}`),
	}
	driver := &fakeWeChatExchangeDriver{}
	registry := authn.NewRegistry()
	if err := registry.Register(driver); err != nil {
		t.Fatal(err)
	}
	users := &fakeUsers{byID: map[string]domain.User{userID: user}, byEmail: map[string]string{}}
	authenticators := &fakeAuthenticators{byID: map[string]domain.Authenticator{}}
	aliases := &fakeAliases{byKey: map[string]domain.IdentityAlias{}}
	challenges := &smsChallenges{byID: map[string]domain.AuthChallenge{}}
	providers := &smsProviders{provider: provider}
	audit := &fakeAudit{}
	svc, err := NewAuthentication(AuthenticationOptions{
		Users: users, Authenticators: authenticators, Aliases: aliases, Challenges: challenges,
		Providers: providers, Sessions: &fakeSessions{byHash: map[string]domain.Session{}, byID: map[string]domain.Session{}},
		Tx: fakeTx{}, Audit: audit, Registry: registry,
		Throttle: &fakeThrottle{failures: map[string]int{}, blocked: map[string]bool{}},
		Clock:    clock.Fixed{At: now}, OTP: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	return &wechatBindingFixture{
		svc: svc, users: users, authenticators: authenticators, aliases: aliases,
		challenges: challenges, providers: providers, audit: audit, registry: registry,
		driver: driver, provider: provider, userID: userID,
	}
}

func (f *wechatBindingFixture) start(t *testing.T) (string, string) {
	t.Helper()
	result, err := f.svc.StartWeChatBinding(context.Background(), WeChatBindingStartInput{
		UserID: f.userID, ProviderKey: "wechat-test", RedirectURI: "https://iam.example/callback",
	})
	if err != nil {
		t.Fatalf("StartWeChatBinding: %v", err)
	}
	parsed, err := url.Parse(result.AuthorizationURL)
	if err != nil {
		t.Fatal(err)
	}
	state := parsed.Query().Get("state")
	parts := strings.SplitN(state, ".", 2)
	if len(parts) != 2 {
		t.Fatalf("invalid state %q", state)
	}
	return state, parts[0]
}

func TestWeChatBindingStartFailureBranches(t *testing.T) {
	now := time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC)
	if _, err := newWeChatBindingFixture(t, now).svc.StartWeChatBinding(context.Background(), WeChatBindingStartInput{}); err == nil {
		t.Fatal("missing start input must fail")
	}
	f := newWeChatBindingFixture(t, now)
	if _, err := f.svc.StartWeChatBinding(context.Background(), WeChatBindingStartInput{
		UserID: "missing", RedirectURI: "https://iam.example/callback",
	}); err == nil {
		t.Fatal("missing user must fail")
	}
	f = newWeChatBindingFixture(t, now)
	user := f.users.byID[f.userID]
	disabled, err := user.Disable(now)
	if err != nil {
		t.Fatal(err)
	}
	f.users.byID[f.userID] = disabled
	if _, err := f.svc.StartWeChatBinding(context.Background(), WeChatBindingStartInput{
		UserID: f.userID, RedirectURI: "https://iam.example/callback",
	}); err == nil {
		t.Fatal("disabled user must fail")
	}

	f = newWeChatBindingFixture(t, now)
	f.providers.findErr = errors.New("provider unavailable")
	if _, err := f.svc.StartWeChatBinding(context.Background(), WeChatBindingStartInput{
		UserID: f.userID, ProviderKey: "wechat-test", RedirectURI: "https://iam.example/callback",
	}); err == nil {
		t.Fatal("provider error must fail")
	}
	f = newWeChatBindingFixture(t, now)
	f.providers.provider.Enabled = false
	if _, err := f.svc.StartWeChatBinding(context.Background(), WeChatBindingStartInput{
		UserID: f.userID, ProviderKey: "wechat-test", RedirectURI: "https://iam.example/callback",
	}); err == nil {
		t.Fatal("disabled provider must fail")
	}
	f = newWeChatBindingFixture(t, now)
	f.providers.provider.Method = authn.MethodSMS
	if _, err := f.svc.StartWeChatBinding(context.Background(), WeChatBindingStartInput{
		UserID: f.userID, ProviderKey: "wechat-test", RedirectURI: "https://iam.example/callback",
	}); err == nil {
		t.Fatal("provider method mismatch must fail")
	}

	f = newWeChatBindingFixture(t, now)
	plainRegistry := authn.NewRegistry()
	if err := plainRegistry.Register(&fakeWeChatPlainDriver{}); err != nil {
		t.Fatal(err)
	}
	f.svc.opts.Registry = plainRegistry
	f.provider.Driver = "wechat-plain"
	f.providers.provider = f.provider
	if _, err := f.svc.StartWeChatBinding(context.Background(), WeChatBindingStartInput{
		UserID: f.userID, ProviderKey: "wechat-test", RedirectURI: "https://iam.example/callback",
	}); err == nil {
		t.Fatal("driver without redirect support must fail")
	}

	f = newWeChatBindingFixture(t, now)
	f.driver.authErr = errors.New("authorize failed")
	if _, err := f.svc.StartWeChatBinding(context.Background(), WeChatBindingStartInput{
		UserID: f.userID, ProviderKey: "wechat-test", RedirectURI: "https://iam.example/callback",
	}); err == nil {
		t.Fatal("authorization URL error must fail")
	}

	f = newWeChatBindingFixture(t, now)
	f.challenges.createErr = errors.New("challenge unavailable")
	if _, err := f.svc.StartWeChatBinding(context.Background(), WeChatBindingStartInput{
		UserID: f.userID, ProviderKey: "wechat-test", RedirectURI: "https://iam.example/callback",
	}); err == nil {
		t.Fatal("challenge create error must fail")
	}
}

func TestWeChatBindingCompleteFailureBranches(t *testing.T) {
	now := time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC)
	f := newWeChatBindingFixture(t, now)
	if _, err := f.svc.CompleteWeChatBinding(context.Background(), WeChatBindingCompleteInput{}); err == nil {
		t.Fatal("empty completion must fail")
	}
	state, challengeID := f.start(t)
	if _, err := f.svc.CompleteWeChatBinding(context.Background(), WeChatBindingCompleteInput{
		UserID: "", State: state, Code: "code",
	}); err == nil {
		t.Fatal("missing user must fail")
	}
	if _, err := f.svc.CompleteWeChatBinding(context.Background(), WeChatBindingCompleteInput{
		UserID: f.userID, State: "invalid", Code: "code",
	}); err == nil {
		t.Fatal("invalid state must fail")
	}
	if _, err := f.svc.CompleteWeChatBinding(context.Background(), WeChatBindingCompleteInput{
		UserID: f.userID, State: challengeID + ".missing", Code: "code",
	}); err == nil {
		t.Fatal("unknown challenge must fail")
	}
	if _, err := f.svc.CompleteWeChatBinding(context.Background(), WeChatBindingCompleteInput{
		UserID: f.userID, State: state + "x", Code: "code",
	}); err == nil {
		t.Fatal("tampered state must fail")
	}
	if _, err := f.svc.CompleteWeChatBinding(context.Background(), WeChatBindingCompleteInput{
		UserID: f.userID, State: state, Code: "",
	}); err == nil {
		t.Fatal("empty code must fail")
	}

	f = newWeChatBindingFixture(t, now)
	f.challenges.findErr = errors.New("challenge unavailable")
	if _, err := f.svc.CompleteWeChatBinding(context.Background(), WeChatBindingCompleteInput{
		UserID: f.userID, State: "challenge.token", Code: "code",
	}); err == nil {
		t.Fatal("challenge lookup error must fail")
	}

	for _, testCase := range []struct {
		name   string
		mutate func(*wechatBindingFixture, *domain.AuthChallenge)
	}{
		{name: "wrong purpose", mutate: func(_ *wechatBindingFixture, item *domain.AuthChallenge) {
			item.Purpose = "login"
		}},
		{name: "wrong method", mutate: func(_ *wechatBindingFixture, item *domain.AuthChallenge) {
			item.Method = authn.MethodSMS
		}},
		{name: "wrong user", mutate: func(_ *wechatBindingFixture, item *domain.AuthChallenge) {
			item.UserID = "019b0000-0000-7000-8000-000000001599"
		}},
		{name: "expired", mutate: func(_ *wechatBindingFixture, item *domain.AuthChallenge) {
			item.ExpiresAt = now.Add(-time.Minute)
		}},
		{name: "consumed", mutate: func(_ *wechatBindingFixture, item *domain.AuthChallenge) {
			item.ConsumedAt = &now
		}},
		{name: "attempts exhausted", mutate: func(_ *wechatBindingFixture, item *domain.AuthChallenge) {
			item.Attempts = item.MaxAttempts
		}},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			fresh := newWeChatBindingFixture(t, now)
			freshState, _ := fresh.start(t)
			for key, item := range fresh.challenges.byID {
				testCase.mutate(fresh, &item)
				fresh.challenges.byID[key] = item
			}
			if _, err := fresh.svc.CompleteWeChatBinding(context.Background(), WeChatBindingCompleteInput{
				UserID: fresh.userID, State: freshState, Code: "code",
			}); err == nil {
				t.Fatal("invalid challenge must fail")
			}
		})
	}

	f = newWeChatBindingFixture(t, now)
	state, _ = f.start(t)
	f.challenges.consumeErr = errors.New("consume failed")
	if _, err := f.svc.CompleteWeChatBinding(context.Background(), WeChatBindingCompleteInput{
		UserID: f.userID, State: state, Code: "code",
	}); err == nil {
		t.Fatal("consume error must fail")
	}

	f = newWeChatBindingFixture(t, now)
	state, _ = f.start(t)
	f.providers.findErr = errors.New("provider unavailable")
	if _, err := f.svc.CompleteWeChatBinding(context.Background(), WeChatBindingCompleteInput{
		UserID: f.userID, State: state, Code: "code",
	}); err == nil {
		t.Fatal("provider lookup error must fail")
	}

	f = newWeChatBindingFixture(t, now)
	state, _ = f.start(t)
	f.providers.provider.Enabled = false
	if _, err := f.svc.CompleteWeChatBinding(context.Background(), WeChatBindingCompleteInput{
		UserID: f.userID, State: state, Code: "code",
	}); err == nil {
		t.Fatal("provider resolution failure must fail")
	}

	f = newWeChatBindingFixture(t, now)
	state, _ = f.start(t)
	f.driver.exchangeErr = authn.ErrInvalidCredentials
	if _, err := f.svc.CompleteWeChatBinding(context.Background(), WeChatBindingCompleteInput{
		UserID: f.userID, State: state, Code: "code",
	}); err == nil {
		t.Fatal("invalid wechat identity must fail")
	}

	f = newWeChatBindingFixture(t, now)
	state, _ = f.start(t)
	f.driver.exchangeErr = authn.ErrUnavailable
	if _, err := f.svc.CompleteWeChatBinding(context.Background(), WeChatBindingCompleteInput{
		UserID: f.userID, State: state, Code: "code",
	}); err == nil {
		t.Fatal("wechat exchange unavailable must fail")
	}

	f = newWeChatBindingFixture(t, now)
	state, _ = f.start(t)
	delete(f.users.byID, f.userID)
	if _, err := f.svc.CompleteWeChatBinding(context.Background(), WeChatBindingCompleteInput{
		UserID: f.userID, State: state, Code: "code",
	}); err == nil {
		t.Fatal("missing user during completion must fail")
	}

	f = newWeChatBindingFixture(t, now)
	state, _ = f.start(t)
	user := f.users.byID[f.userID]
	disabled, err := user.Disable(now)
	if err != nil {
		t.Fatal(err)
	}
	f.users.byID[f.userID] = disabled
	if _, err := f.svc.CompleteWeChatBinding(context.Background(), WeChatBindingCompleteInput{
		UserID: f.userID, State: state, Code: "code",
	}); err == nil {
		t.Fatal("disabled user during completion must fail")
	}

	for _, testCase := range []struct {
		name  string
		setup func(*wechatBindingFixture)
	}{
		{name: "alias conflict", setup: func(f *wechatBindingFixture) {
			f.aliases.byKey["wechat-op:openid:openid-1"] = domain.IdentityAlias{
				ID: "alias-conflict", UserID: "019b0000-0000-7000-8000-000000001598",
				Namespace: "wechat-op", AliasType: "openid", AliasValue: "openid-1",
			}
		}},
		{name: "alias lookup error", setup: func(f *wechatBindingFixture) {
			f.aliases.findErr = errors.New("alias unavailable")
		}},
		{name: "authenticator create error", setup: func(f *wechatBindingFixture) {
			f.authenticators.createErr = errors.New("authenticator unavailable")
		}},
		{name: "alias create error", setup: func(f *wechatBindingFixture) {
			f.aliases.createErr = errors.New("alias unavailable")
		}},
		{name: "audit error", setup: func(f *wechatBindingFixture) {
			f.audit.err = errors.New("audit unavailable")
		}},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			fresh := newWeChatBindingFixture(t, now)
			freshState, _ := fresh.start(t)
			testCase.setup(fresh)
			if _, err := fresh.svc.CompleteWeChatBinding(context.Background(), WeChatBindingCompleteInput{
				UserID: fresh.userID, State: freshState, Code: "code",
			}); err == nil {
				t.Fatal("completion failure must be reported")
			}
		})
	}
}
