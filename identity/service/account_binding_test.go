// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: identity/service account binding tests
// +----------------------------------------------------------------------
package service

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/darkerjoe/lioniam/identity/authn"
	"github.com/darkerjoe/lioniam/identity/domain"
	"github.com/darkerjoe/lioniam/platform/clock"
)

func TestSMSBindingAndRemoval(t *testing.T) {
	now := time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC)
	userID := "019b0000-0000-7000-8000-000000001001"
	user, err := domain.NewUser(domain.NewUserParams{
		ID: userID, DisplayName: "Bind User", Status: domain.UserActive, CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	provider := domain.AuthProvider{
		ID: "019b0000-0000-7000-8000-000000001002", Key: "sms-test", Method: authn.MethodSMS,
		Driver: "sms", Enabled: true, Config: []byte(`{}`),
	}
	registry := authn.NewRegistry()
	driver := &fakeOTPDriver{}
	if err := registry.Register(driver); err != nil {
		t.Fatal(err)
	}
	authenticators := &fakeAuthenticators{byID: map[string]domain.Authenticator{
		"019b0000-0000-7000-8000-000000001003": {
			ID: "019b0000-0000-7000-8000-000000001003", UserID: userID, Method: "password",
			Driver: "password", Subject: "bind@example.com", Status: domain.AuthenticatorActive, CreatedAt: now, UpdatedAt: now,
		},
	}}
	svc, err := NewAuthentication(AuthenticationOptions{
		Users:          &fakeUsers{byID: map[string]domain.User{userID: user}, byEmail: map[string]string{}},
		Authenticators: authenticators, Aliases: &fakeAliases{byKey: map[string]domain.IdentityAlias{}},
		Challenges: &smsChallenges{byID: map[string]domain.AuthChallenge{}},
		Providers:  &smsProviders{provider: provider}, Sessions: &fakeSessions{byHash: map[string]domain.Session{}, byID: map[string]domain.Session{}},
		Tx: fakeTx{}, Audit: &fakeAudit{}, Registry: registry,
		Throttle: &fakeThrottle{failures: map[string]int{}, blocked: map[string]bool{}},
		Clock:    clock.Fixed{At: now}, OTP: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	start, err := svc.StartSMSBinding(context.Background(), SMSBindingStartInput{UserID: userID, Phone: "+8613800138000"})
	if err != nil {
		t.Fatalf("StartSMSBinding: %v", err)
	}
	bound, err := svc.CompleteSMSBinding(context.Background(), SMSBindingCompleteInput{
		UserID: userID, ChallengeID: start.ChallengeID, Code: driver.code,
	})
	if err != nil || bound.Method != authn.MethodSMS {
		t.Fatalf("CompleteSMSBinding bound=%+v err=%v", bound, err)
	}
	if items, err := svc.ListAuthenticators(context.Background(), userID); err != nil || len(items) != 2 {
		t.Fatalf("list authenticators = %+v err=%v", items, err)
	}
	duplicate, err := svc.StartSMSBinding(context.Background(), SMSBindingStartInput{UserID: userID, Phone: "+8613800138000"})
	if err == nil {
		t.Fatalf("already bound phone must conflict: %+v", duplicate)
	}
	if !errors.Is(err, domain.ErrAuthnConflict) {
		t.Fatalf("duplicate binding err = %v", err)
	}
	if err := svc.RemoveAuthenticator(context.Background(), userID, bound.ID, "127.0.0.1"); err != nil {
		t.Fatalf("RemoveAuthenticator: %v", err)
	}
	items, err := svc.ListAuthenticators(context.Background(), userID)
	if err != nil || len(items) != 1 {
		t.Fatalf("after removal = %+v err=%v", items, err)
	}
	if err := svc.RemoveAuthenticator(context.Background(), userID, "019b0000-0000-7000-8000-000000001003", "127.0.0.1"); err == nil {
		t.Fatal("removing the last authenticator must fail")
	}
	if _, err := svc.StartSMSBinding(context.Background(), SMSBindingStartInput{UserID: userID, Phone: "+8613800138000"}); err != nil {
		t.Fatalf("rebind after removal: %v", err)
	}
	if _, err := svc.StartSMSBinding(context.Background(), SMSBindingStartInput{UserID: "missing", Phone: "+8613800138002"}); err == nil {
		t.Fatal("missing binding user must fail")
	}
	if _, err := svc.StartSMSBinding(context.Background(), SMSBindingStartInput{UserID: userID, Phone: "not-a-phone"}); err == nil {
		t.Fatal("invalid binding phone must fail")
	}
	if _, err := svc.CompleteSMSBinding(context.Background(), SMSBindingCompleteInput{}); err == nil {
		t.Fatal("empty binding completion must fail")
	}
	if _, err := svc.CompleteSMSBinding(context.Background(), SMSBindingCompleteInput{
		UserID: userID, ChallengeID: "missing", Code: "123456",
	}); err == nil {
		t.Fatal("missing binding challenge must fail")
	}
	second, err := svc.StartSMSBinding(context.Background(), SMSBindingStartInput{UserID: userID, Phone: "+8613800138001"})
	if err != nil {
		t.Fatalf("second StartSMSBinding: %v", err)
	}
	if _, err := svc.CompleteSMSBinding(context.Background(), SMSBindingCompleteInput{
		UserID: "019b0000-0000-7000-8000-000000001099", ChallengeID: second.ChallengeID, Code: driver.code,
	}); err == nil {
		t.Fatal("binding for another user must fail")
	}
	if _, err := svc.CompleteSMSBinding(context.Background(), SMSBindingCompleteInput{
		UserID: userID, ChallengeID: second.ChallengeID, Code: "wrong code",
	}); err == nil {
		t.Fatal("wrong binding code must fail")
	}
	if _, err := svc.CompleteSMSBinding(context.Background(), SMSBindingCompleteInput{
		UserID: userID, ChallengeID: second.ChallengeID, Code: driver.code,
	}); err != nil {
		t.Fatalf("binding after wrong code: %v", err)
	}
	expired, err := svc.StartSMSBinding(context.Background(), SMSBindingStartInput{UserID: userID, Phone: "+8613800138003"})
	if err != nil {
		t.Fatal(err)
	}
	challenges := svc.opts.Challenges.(*smsChallenges)
	challenge := challenges.byID[expired.ChallengeID]
	challenge.ExpiresAt = now.Add(-time.Minute)
	challenge.UpdatedAt = now
	challenges.byID[expired.ChallengeID] = challenge
	if _, err := svc.CompleteSMSBinding(context.Background(), SMSBindingCompleteInput{
		UserID: userID, ChallengeID: expired.ChallengeID, Code: driver.code,
	}); err == nil {
		t.Fatal("expired binding challenge must fail")
	}
	svc.opts.Providers = &missingProviders{}
	if _, err := svc.StartSMSBinding(context.Background(), SMSBindingStartInput{
		UserID: userID, Phone: "+8613800138004",
	}); err == nil {
		t.Fatal("missing binding provider must fail")
	}
}
