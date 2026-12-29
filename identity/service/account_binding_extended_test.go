// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: identity/service 微信与邮箱认证器绑定测试
// +----------------------------------------------------------------------
package service

import (
	"context"
	"net/url"
	"regexp"
	"testing"
	"time"

	"github.com/darkerjoe/lioniam/identity/authn"
	"github.com/darkerjoe/lioniam/identity/domain"
	"github.com/darkerjoe/lioniam/platform/clock"
)

func TestWeChatBinding(t *testing.T) {
	now := time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC)
	userID := "019b0000-0000-7000-8000-000000001101"
	passwordID := "019b0000-0000-7000-8000-000000001102"
	user, err := domain.NewUser(domain.NewUserParams{
		ID: userID, DisplayName: "WeChat Bind", Status: domain.UserActive, CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	provider := domain.AuthProvider{
		ID: "provider-1", Key: "wechat-test", Method: authn.MethodWeChat, Driver: "wechat-test",
		Channel: "web_qr", Enabled: true, Config: []byte(`{}`),
	}
	registry := authn.NewRegistry()
	if err := registry.Register(&fakeWeChatExchangeDriver{}); err != nil {
		t.Fatal(err)
	}
	users := &fakeUsers{byID: map[string]domain.User{userID: user}, byEmail: map[string]string{}}
	aliases := &fakeAliases{byKey: map[string]domain.IdentityAlias{}}
	authenticators := &fakeAuthenticators{byID: map[string]domain.Authenticator{
		passwordID: {ID: passwordID, UserID: userID, Method: authn.MethodPassword, Driver: "password", Status: domain.AuthenticatorActive},
	}}
	challenges := &smsChallenges{byID: map[string]domain.AuthChallenge{}}
	svc, err := NewAuthentication(AuthenticationOptions{
		Users: users, Authenticators: authenticators, Aliases: aliases, Challenges: challenges,
		Providers: &smsProviders{provider: provider}, Sessions: &fakeSessions{byHash: map[string]domain.Session{}, byID: map[string]domain.Session{}},
		Tx: fakeTx{}, Audit: &fakeAudit{}, Registry: registry,
		Throttle: &fakeThrottle{failures: map[string]int{}, blocked: map[string]bool{}},
		Clock:    clock.Fixed{At: now}, OTP: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	start, err := svc.StartWeChatBinding(context.Background(), WeChatBindingStartInput{
		UserID: userID, ProviderKey: "wechat-test", RedirectURI: "https://iam.example/v1/auth/account/authenticators/wechat/callback",
	})
	if err != nil {
		t.Fatalf("StartWeChatBinding: %v", err)
	}
	parsed, err := url.Parse(start.AuthorizationURL)
	if err != nil {
		t.Fatal(err)
	}
	state := parsed.Query().Get("state")
	if _, err := svc.CompleteWeChatBinding(context.Background(), WeChatBindingCompleteInput{
		UserID: "019b0000-0000-7000-8000-000000001199", State: state, Code: "wx-code",
	}); err == nil {
		t.Fatal("binding for another user must fail")
	}
	// The challenge is still usable because the user mismatch fails before consumption.
	authenticator, err := svc.CompleteWeChatBinding(context.Background(), WeChatBindingCompleteInput{
		UserID: userID, State: state, Code: "wx-code",
	})
	if err != nil || authenticator.Method != authn.MethodWeChat || authenticator.Identifier != "openid-1" {
		t.Fatalf("CompleteWeChatBinding authenticator=%+v err=%v", authenticator, err)
	}
	if _, ok := aliases.byKey["wechat-op:openid:openid-1"]; !ok {
		t.Fatal("wechat openid alias was not created")
	}
	if _, ok := aliases.byKey["wechat-op:unionid:unionid-1"]; !ok {
		t.Fatal("wechat unionid alias was not created")
	}
	second, err := svc.StartWeChatBinding(context.Background(), WeChatBindingStartInput{
		UserID: userID, ProviderKey: "wechat-test", RedirectURI: "https://iam.example/callback",
	})
	if err != nil {
		t.Fatal(err)
	}
	secondURL, err := url.Parse(second.AuthorizationURL)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CompleteWeChatBinding(context.Background(), WeChatBindingCompleteInput{
		UserID: userID, State: secondURL.Query().Get("state"), Code: "wx-code",
	}); err == nil {
		t.Fatal("duplicate wechat binding must conflict")
	}
	if err := svc.RemoveAuthenticator(context.Background(), userID, authenticator.ID, "127.0.0.1"); err != nil {
		t.Fatalf("remove wechat authenticator: %v", err)
	}
	if _, ok := aliases.byKey["wechat-op:openid:openid-1"]; ok {
		t.Fatal("removed wechat authenticator left alias behind")
	}
	if _, err := svc.StartWeChatBinding(context.Background(), WeChatBindingStartInput{
		UserID: userID, ProviderKey: "wechat-test", RedirectURI: "https://iam.example/callback",
	}); err != nil {
		t.Fatalf("start wechat binding after removal: %v", err)
	}
}

func TestEmailBinding(t *testing.T) {
	now := time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC)
	userID := "019b0000-0000-7000-8000-000000001201"
	passwordID := "019b0000-0000-7000-8000-000000001202"
	user, err := domain.NewUser(domain.NewUserParams{
		ID: userID, DisplayName: "Email Bind", Status: domain.UserActive, CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	outbox := &fakeOutbox{}
	users := &fakeUsers{byID: map[string]domain.User{userID: user}, byEmail: map[string]string{}}
	aliases := &fakeAliases{byKey: map[string]domain.IdentityAlias{}}
	svc, err := NewAuthentication(AuthenticationOptions{
		Users: users, Authenticators: &fakeAuthenticators{byID: map[string]domain.Authenticator{
			passwordID: {ID: passwordID, UserID: userID, Method: authn.MethodPassword, Driver: "password", Status: domain.AuthenticatorActive},
		}},
		Aliases: aliases, Challenges: &smsChallenges{byID: map[string]domain.AuthChallenge{}},
		Providers: &fakeProviders{}, Sessions: &fakeSessions{byHash: map[string]domain.Session{}, byID: map[string]domain.Session{}},
		Tx: fakeTx{}, Outbox: outbox, Audit: &fakeAudit{}, Registry: authn.NewRegistry(),
		Throttle: &fakeThrottle{failures: map[string]int{}, blocked: map[string]bool{}},
		Clock:    clock.Fixed{At: now}, OTP: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.StartEmailBinding(context.Background(), EmailBindingStartInput{UserID: userID, Email: "invalid"}); err == nil {
		t.Fatal("invalid email must fail")
	}
	start, err := svc.StartEmailBinding(context.Background(), EmailBindingStartInput{
		UserID: userID, Email: "Bind@Example.com", IP: "127.0.0.1",
	})
	if err != nil {
		t.Fatalf("StartEmailBinding: %v", err)
	}
	payload := outbox.lastEmail()
	if payload.Subject == "" || payload.Text == "" {
		t.Fatalf("email payload = %+v", payload)
	}
	code := regexp.MustCompile(`\d{6}`).FindString(payload.Text)
	if code == "" {
		t.Fatalf("email text has no code: %q", payload.Text)
	}
	wrongCode := "000000"
	if code == wrongCode {
		wrongCode = "000001"
	}
	if _, err := svc.CompleteEmailBinding(context.Background(), EmailBindingCompleteInput{
		UserID: userID, ChallengeID: start.ChallengeID, Code: wrongCode,
	}); err == nil {
		t.Fatal("wrong email code must fail")
	}
	authenticator, err := svc.CompleteEmailBinding(context.Background(), EmailBindingCompleteInput{
		UserID: userID, ChallengeID: start.ChallengeID, Code: code, IP: "127.0.0.1",
	})
	if err != nil || authenticator.Method != authn.MethodEmail || authenticator.Identifier != "bind@example.com" {
		t.Fatalf("CompleteEmailBinding authenticator=%+v err=%v", authenticator, err)
	}
	if got := users.byID[userID].Email(); got != "bind@example.com" {
		t.Fatalf("bound user email = %q", got)
	}
	if _, ok := aliases.byKey["global:email:bind@example.com"]; !ok {
		t.Fatal("email alias was not created")
	}
	if _, err := svc.StartEmailBinding(context.Background(), EmailBindingStartInput{
		UserID: userID, Email: "second@example.com",
	}); err == nil {
		t.Fatal("user with an email cannot bind another email")
	}
	if err := svc.RemoveAuthenticator(context.Background(), userID, authenticator.ID, "127.0.0.1"); err != nil {
		t.Fatalf("remove email authenticator: %v", err)
	}
	if got := users.byID[userID].Email(); got != "" {
		t.Fatalf("email after removal = %q", got)
	}
	if _, ok := aliases.byKey["global:email:bind@example.com"]; ok {
		t.Fatal("removed email authenticator left alias behind")
	}
}

func TestEmailBindingConflictAndDeliveryFailure(t *testing.T) {
	now := time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC)
	userID := "019b0000-0000-7000-8000-000000001301"
	otherID := "019b0000-0000-7000-8000-000000001302"
	user, err := domain.NewUser(domain.NewUserParams{
		ID: userID, DisplayName: "Email Conflict", Status: domain.UserActive, CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	other, err := domain.NewUser(domain.NewUserParams{
		ID: otherID, Email: "taken@example.com", DisplayName: "Other", Status: domain.UserActive, CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	aliases := &fakeAliases{byKey: map[string]domain.IdentityAlias{
		"global:email:taken@example.com": {ID: "alias-1", UserID: otherID, Namespace: "global", AliasType: "email", AliasValue: "taken@example.com"},
	}}
	svc, err := NewAuthentication(AuthenticationOptions{
		Users:          &fakeUsers{byID: map[string]domain.User{userID: user, otherID: other}, byEmail: map[string]string{"taken@example.com": otherID}},
		Authenticators: &fakeAuthenticators{byID: map[string]domain.Authenticator{}},
		Aliases:        aliases, Challenges: &smsChallenges{byID: map[string]domain.AuthChallenge{}},
		Providers: &fakeProviders{}, Sessions: &fakeSessions{byHash: map[string]domain.Session{}, byID: map[string]domain.Session{}},
		Tx: fakeTx{}, Outbox: &fakeOutbox{}, Audit: &fakeAudit{}, Registry: authn.NewRegistry(),
		Throttle: &fakeThrottle{failures: map[string]int{}, blocked: map[string]bool{}},
		Clock:    clock.Fixed{At: now}, OTP: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.StartEmailBinding(context.Background(), EmailBindingStartInput{
		UserID: userID, Email: "taken@example.com",
	}); err == nil {
		t.Fatal("email already used by another user must conflict")
	}
	svc.opts.Outbox = nil
	if _, err := svc.StartEmailBinding(context.Background(), EmailBindingStartInput{
		UserID: userID, Email: "fresh@example.com",
	}); err == nil {
		t.Fatal("binding without outbox must fail")
	}
}
