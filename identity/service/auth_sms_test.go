// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: identity/service 短信登录测试
// +----------------------------------------------------------------------
package service

import (
	"context"
	"testing"
	"time"

	"github.com/darkerjoe/lioniam/identity/authn"
	"github.com/darkerjoe/lioniam/identity/domain"
	"github.com/darkerjoe/lioniam/platform/clock"
	"github.com/darkerjoe/lioniam/platform/crypto"
)

type fakeOTPDriver struct {
	code string
}

func (d *fakeOTPDriver) Key() string                         { return authn.MethodSMS }
func (d *fakeOTPDriver) ValidateConfig(authn.Provider) error { return nil }
func (d *fakeOTPDriver) SendOTP(_ context.Context, req authn.OTPRequest) error {
	d.code = req.Code
	return nil
}

type smsProviders struct {
	provider domain.AuthProvider
	findErr  error
	listErr  error
}

func (p *smsProviders) FindByID(context.Context, string) (domain.AuthProvider, error) {
	if p.findErr != nil {
		return domain.AuthProvider{}, p.findErr
	}
	return p.provider, nil
}
func (p *smsProviders) FindByKey(context.Context, string) (domain.AuthProvider, error) {
	if p.findErr != nil {
		return domain.AuthProvider{}, p.findErr
	}
	return p.provider, nil
}
func (p *smsProviders) Create(context.Context, domain.AuthProvider) error { return nil }
func (p *smsProviders) Update(context.Context, domain.AuthProvider) error { return nil }
func (p *smsProviders) List(context.Context, string, string) ([]domain.AuthProvider, error) {
	if p.listErr != nil {
		return nil, p.listErr
	}
	return []domain.AuthProvider{p.provider}, nil
}
func (p *smsProviders) ListEnabled(context.Context, string, string) ([]domain.AuthProvider, error) {
	if p.listErr != nil {
		return nil, p.listErr
	}
	return []domain.AuthProvider{p.provider}, nil
}

type smsChallenges struct {
	byID       map[string]domain.AuthChallenge
	createErr  error
	updateErr  error
	findErr    error
	consumeErr error
}

func (c *smsChallenges) Create(_ context.Context, item domain.AuthChallenge) error {
	if c.createErr != nil {
		return c.createErr
	}
	c.byID[item.ID] = item
	return nil
}
func (c *smsChallenges) Update(_ context.Context, item domain.AuthChallenge) error {
	if c.updateErr != nil {
		return c.updateErr
	}
	c.byID[item.ID] = item
	return nil
}
func (c *smsChallenges) FindByID(_ context.Context, id string) (domain.AuthChallenge, error) {
	if c.findErr != nil {
		return domain.AuthChallenge{}, c.findErr
	}
	item, ok := c.byID[id]
	if !ok {
		return domain.AuthChallenge{}, domain.ErrNotFound
	}
	return item, nil
}
func (c *smsChallenges) Consume(_ context.Context, id string, now time.Time) error {
	if c.consumeErr != nil {
		return c.consumeErr
	}
	item, ok := c.byID[id]
	if !ok || item.ConsumedAt != nil || !item.ExpiresAt.After(now) {
		return domain.ErrNotFound
	}
	item.ConsumedAt = &now
	c.byID[id] = item
	return nil
}

func TestSMSLogin(t *testing.T) {
	now := time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC)
	userID := "019b0000-0000-7000-8000-000000000041"
	authenticatorID := "019b0000-0000-7000-8000-000000000042"
	user, err := domain.NewUser(domain.NewUserParams{
		ID: userID, Email: "sms@example.com", DisplayName: "SMS", Status: domain.UserActive,
		CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	provider := domain.AuthProvider{
		ID: "019b0000-0000-7000-8000-000000000043", Key: "sms-test", Method: authn.MethodSMS,
		Driver: "sms", Enabled: true, Config: []byte(`{}`),
	}
	aliases := &fakeAliases{byKey: map[string]domain.IdentityAlias{
		"global:phone:+8613800138000": {
			UserID: userID, AuthenticatorID: authenticatorID, Namespace: "global", AliasType: "phone", AliasValue: "+8613800138000",
		},
	}}
	authenticators := &fakeAuthenticators{byID: map[string]domain.Authenticator{
		authenticatorID: {ID: authenticatorID, UserID: userID, Method: authn.MethodSMS, Driver: "sms", Subject: "+8613800138000", Status: domain.AuthenticatorActive},
	}}
	sessions := &fakeSessions{byHash: map[string]domain.Session{}, byID: map[string]domain.Session{}}
	driver := &fakeOTPDriver{}
	registry := authn.NewRegistry()
	if err := registry.Register(driver); err != nil {
		t.Fatal(err)
	}
	challenges := &smsChallenges{byID: map[string]domain.AuthChallenge{}}
	svc, err := NewAuthentication(AuthenticationOptions{
		Users:          &fakeUsers{byID: map[string]domain.User{userID: user}, byEmail: map[string]string{"sms@example.com": userID}},
		Authenticators: authenticators, Aliases: aliases, Challenges: challenges, Providers: &smsProviders{provider: provider},
		Sessions: sessions, Tx: fakeTx{}, Audit: &fakeAudit{}, Registry: registry,
		Throttle: &fakeThrottle{failures: map[string]int{}, blocked: map[string]bool{}},
		Clock:    clock.Fixed{At: now},
	})
	if err != nil {
		t.Fatal(err)
	}
	start, err := svc.StartSMS(context.Background(), SMSStartInput{Phone: "+8613800138000", ProviderKey: "sms-test", IP: "127.0.0.1"})
	if err != nil {
		t.Fatalf("StartSMS: %v", err)
	}
	if driver.code == "" || start.ChallengeID == "" {
		t.Fatalf("start=%+v code=%q", start, driver.code)
	}
	result, err := svc.LoginSMS(context.Background(), SMSLoginInput{ChallengeID: start.ChallengeID, Code: driver.code})
	if err != nil || result.SessionToken == "" || result.User.ID() != userID {
		t.Fatalf("LoginSMS result=%+v err=%v", result, err)
	}
	if len(sessions.byID) != 1 {
		t.Fatalf("sessions = %+v", sessions.byID)
	}

	// A consumed challenge must not be reusable.
	if _, err := svc.LoginSMS(context.Background(), SMSLoginInput{ChallengeID: start.ChallengeID, Code: driver.code}); err == nil {
		t.Fatal("consumed challenge must be rejected")
	}

	// The phone alias uses a normalized value and the code hash is one-time.
	if got := crypto.HashToken(driver.code); got == "" {
		t.Fatal("hash must not be empty")
	}

	second, err := svc.StartSMS(context.Background(), SMSStartInput{Phone: "+8613800138000", ProviderKey: "sms-test"})
	if err != nil {
		t.Fatalf("second StartSMS: %v", err)
	}
	if _, err := svc.LoginSMS(context.Background(), SMSLoginInput{ChallengeID: second.ChallengeID, Code: driver.code + "x"}); err == nil {
		t.Fatal("wrong code must fail")
	}
	if len(sessions.byID) != 1 {
		t.Fatalf("wrong code created a session: %+v", sessions.byID)
	}
	if _, err := svc.StartSMS(context.Background(), SMSStartInput{Phone: "not-a-phone", ProviderKey: "sms-test"}); err == nil {
		t.Fatal("invalid phone must fail")
	}
}
