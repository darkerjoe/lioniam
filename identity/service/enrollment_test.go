// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: identity/service Enrollment 与应用登记测试
// +----------------------------------------------------------------------
package service

import (
	"context"
	"errors"
	"net/url"
	"testing"
	"time"

	"github.com/darkerjoe/lioniam/identity/authn"
	"github.com/darkerjoe/lioniam/identity/domain"
	passworddriver "github.com/darkerjoe/lioniam/identity/infra/authn/password"
	"github.com/darkerjoe/lioniam/platform/clock"
)

type fakeWeChatExchangeDriver struct {
	exchangeErr error
	authErr     error
}

func (d *fakeWeChatExchangeDriver) Key() string                         { return "wechat-test" }
func (d *fakeWeChatExchangeDriver) ValidateConfig(authn.Provider) error { return nil }
func (d *fakeWeChatExchangeDriver) AuthorizationURL(_ context.Context, req authn.RedirectRequest) (string, error) {
	if d.authErr != nil {
		return "", d.authErr
	}
	return "https://wechat.example/authorize?state=" + url.QueryEscape(req.State), nil
}
func (d *fakeWeChatExchangeDriver) ExchangeCode(_ context.Context, _ authn.CodeExchangeRequest) (authn.VerifiedIdentity, error) {
	if d.exchangeErr != nil {
		return authn.VerifiedIdentity{}, d.exchangeErr
	}
	return authn.VerifiedIdentity{
		Method: authn.MethodWeChat, Driver: "wechat-test", ProviderID: "provider-1", ProviderKey: "wechat-test",
		Channel: "mini_program", Subject: "openid-1", Identifier: "openid-1",
		Aliases: []authn.IdentityAlias{
			{Namespace: "wechat-op", Type: "openid", Value: "openid-1"},
			{Namespace: "wechat-op", Type: "unionid", Value: "unionid-1"},
		},
		Claims: map[string]any{"channel": "mini_program"},
	}, nil
}

func TestEnrollPasswordAndHandoff(t *testing.T) {
	now := time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC)
	registry := authn.NewRegistry()
	if err := registry.Register(passworddriver.New()); err != nil {
		t.Fatal(err)
	}
	users := &fakeUsers{byID: map[string]domain.User{}, byEmail: map[string]string{}}
	authenticators := &fakeAuthenticators{byID: map[string]domain.Authenticator{}}
	aliases := &fakeAliases{byKey: map[string]domain.IdentityAlias{}}
	challenges := &smsChallenges{byID: map[string]domain.AuthChallenge{}}
	sessions := &fakeSessions{byHash: map[string]domain.Session{}, byID: map[string]domain.Session{}}
	outbox := &fakeOutbox{}
	audit := &fakeAudit{}
	svc, err := NewAuthentication(AuthenticationOptions{
		Users: users, Authenticators: authenticators, Aliases: aliases, Challenges: challenges,
		Providers: &fakeProviders{}, Sessions: sessions, Tx: fakeTx{}, Outbox: outbox, Audit: audit,
		Registry: registry, Throttle: &fakeThrottle{failures: map[string]int{}, blocked: map[string]bool{}},
		Clock: clock.Fixed{At: now}, OTP: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	result, err := svc.EnrollPassword(context.Background(), EnrollmentPasswordInput{
		ApplicationID: "019b0000-0000-7000-8000-000000000051", DisplayName: "Enrolled",
		Identifier: "Enrolled@Example.com", Password: "correct horse battery staple",
		RequestID: "request-1", IP: "127.0.0.1",
	})
	if err != nil {
		t.Fatalf("EnrollPassword: %v", err)
	}
	if result.User.ID() == "" || result.LoginTicket == "" {
		t.Fatalf("result = %+v", result)
	}
	assertEnrollmentAuditUsesAppActor(t, audit)
	if _, ok := aliases.byKey["global:email:enrolled@example.com"]; !ok {
		t.Fatalf("aliases = %+v", aliases.byKey)
	}
	if len(outbox.events) == 0 {
		t.Fatal("enrollment must enqueue user events")
	}
	if _, err := svc.CompleteEnrollmentHandoff(context.Background(), EnrollmentHandoffInput{
		Ticket: result.LoginTicket, RequestID: "wrong-request",
	}); err == nil {
		t.Fatal("mismatched handoff request must be rejected")
	}
	login, err := svc.CompleteEnrollmentHandoff(context.Background(), EnrollmentHandoffInput{
		Ticket: result.LoginTicket, RequestID: "request-1",
	})
	if err != nil || login.SessionToken == "" {
		t.Fatalf("handoff login=%+v err=%v", login, err)
	}
	if len(sessions.byID) != 1 {
		t.Fatalf("sessions = %+v", sessions.byID)
	}
	if _, err := svc.EnrollPassword(context.Background(), EnrollmentPasswordInput{
		ApplicationID: "019b0000-0000-7000-8000-000000000051", DisplayName: "Duplicate",
		Identifier: "enrolled@example.com", Password: "correct horse battery staple",
	}); !errors.Is(err, domain.ErrAuthnConflict) {
		t.Fatalf("duplicate enrollment err = %v", err)
	}
}

func TestEnrollWeChatAndHandoff(t *testing.T) {
	now := time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC)
	registry := authn.NewRegistry()
	if err := registry.Register(&fakeWeChatExchangeDriver{}); err != nil {
		t.Fatal(err)
	}
	provider := domain.AuthProvider{
		ID: "provider-1", Key: "wechat-test", Method: authn.MethodWeChat, Driver: "wechat-test",
		Channel: "mini_program", Enabled: true, Config: []byte(`{}`),
	}
	audit := &fakeAudit{}
	svc, err := NewAuthentication(AuthenticationOptions{
		Users:          &fakeUsers{byID: map[string]domain.User{}, byEmail: map[string]string{}},
		Authenticators: &fakeAuthenticators{byID: map[string]domain.Authenticator{}},
		Aliases:        &fakeAliases{byKey: map[string]domain.IdentityAlias{}},
		Challenges:     &smsChallenges{byID: map[string]domain.AuthChallenge{}},
		Providers:      &smsProviders{provider: provider}, Sessions: &fakeSessions{byHash: map[string]domain.Session{}, byID: map[string]domain.Session{}},
		Tx: fakeTx{}, Audit: audit, Registry: registry,
		Throttle: &fakeThrottle{failures: map[string]int{}, blocked: map[string]bool{}},
		Clock:    clock.Fixed{At: now}, OTP: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []EnrollmentWeChatInput{
		{DisplayName: "No App", Code: "code"},
		{ApplicationID: "app-1", Code: "code"},
		{ApplicationID: "app-1", DisplayName: "No Code"},
	} {
		if _, err := svc.EnrollWeChat(context.Background(), invalid); err == nil {
			t.Fatalf("invalid enrollment input must fail: %+v", invalid)
		}
	}
	result, err := svc.EnrollWeChat(context.Background(), EnrollmentWeChatInput{
		ApplicationID: "019b0000-0000-7000-8000-000000000061", ProviderKey: "wechat-test",
		DisplayName: "WeChat User", Code: "wx-code", RequestID: "request-2",
	})
	if err != nil {
		t.Fatalf("EnrollWeChat: %v", err)
	}
	if result.LoginTicket == "" || result.User.ID() == "" {
		t.Fatalf("result = %+v", result)
	}
	assertEnrollmentAuditUsesAppActor(t, audit)
	login, err := svc.CompleteEnrollmentHandoff(context.Background(), EnrollmentHandoffInput{
		Ticket: result.LoginTicket, RequestID: "request-2",
	})
	if err != nil || login.SessionToken == "" {
		t.Fatalf("handoff login=%+v err=%v", login, err)
	}
	if _, err := svc.EnrollWeChat(context.Background(), EnrollmentWeChatInput{
		ApplicationID: "019b0000-0000-7000-8000-000000000061", ProviderKey: "wechat-test",
		DisplayName: "WeChat Duplicate", Code: "wx-code",
	}); !errors.Is(err, domain.ErrAuthnConflict) {
		t.Fatalf("duplicate wechat enrollment err = %v", err)
	}
}

func TestEnrollmentHandoffRejectsInvalidTicket(t *testing.T) {
	svc, err := NewAuthentication(AuthenticationOptions{
		Users:          &fakeUsers{byID: map[string]domain.User{}, byEmail: map[string]string{}},
		Authenticators: &fakeAuthenticators{byID: map[string]domain.Authenticator{}},
		Aliases:        &fakeAliases{byKey: map[string]domain.IdentityAlias{}},
		Challenges:     &smsChallenges{byID: map[string]domain.AuthChallenge{}},
		Providers:      &fakeProviders{}, Sessions: &fakeSessions{byHash: map[string]domain.Session{}, byID: map[string]domain.Session{}},
		Tx: fakeTx{}, Audit: &fakeAudit{}, Registry: authn.NewRegistry(),
		Clock: clock.Fixed{At: time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC)},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CompleteEnrollmentHandoff(context.Background(), EnrollmentHandoffInput{Ticket: "invalid"}); err == nil {
		t.Fatal("invalid ticket must fail")
	}
	if _, err := svc.CompleteEnrollmentHandoff(context.Background(), EnrollmentHandoffInput{
		Ticket: "019b0000-0000-7000-8000-000000000071.missing",
	}); err == nil {
		t.Fatal("unknown handoff challenge must fail")
	}
}

func assertEnrollmentAuditUsesAppActor(t *testing.T, audit *fakeAudit) {
	t.Helper()
	for _, event := range audit.events {
		if event.Action != "enrollment.created" {
			continue
		}
		if event.ActorType != "app" {
			t.Fatalf("enrollment audit actor_type = %q, want app", event.ActorType)
		}
		return
	}
	t.Fatal("enrollment.created audit event was not recorded")
}
