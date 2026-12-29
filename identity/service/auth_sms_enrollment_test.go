// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: identity/service 短信 Enrollment tests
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

func TestSMSEnrollment(t *testing.T) {
	now := time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC)
	provider := domain.AuthProvider{
		ID: "019b0000-0000-7000-8000-000000000201", Key: "sms-test", Method: authn.MethodSMS,
		Driver: "sms", Enabled: true, Config: []byte(`{}`),
	}
	registry := authn.NewRegistry()
	driver := &fakeOTPDriver{}
	if err := registry.Register(driver); err != nil {
		t.Fatal(err)
	}
	users := &fakeUsers{byID: map[string]domain.User{}, byEmail: map[string]string{}}
	aliases := &fakeAliases{byKey: map[string]domain.IdentityAlias{}}
	audit := &fakeAudit{}
	svc, err := NewAuthentication(AuthenticationOptions{
		Users: users, Authenticators: &fakeAuthenticators{byID: map[string]domain.Authenticator{}},
		Aliases: aliases, Challenges: &smsChallenges{byID: map[string]domain.AuthChallenge{}},
		Providers: &smsProviders{provider: provider}, Sessions: &fakeSessions{byHash: map[string]domain.Session{}, byID: map[string]domain.Session{}},
		Tx: fakeTx{}, Audit: audit, Registry: registry,
		Throttle: &fakeThrottle{failures: map[string]int{}, blocked: map[string]bool{}},
		Clock:    clock.Fixed{At: now}, OTP: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	start, err := svc.StartEnrollmentSMS(context.Background(), SMSStartInput{Phone: "+8613800138000", ProviderKey: "sms-test"})
	if err != nil {
		t.Fatalf("StartEnrollmentSMS: %v", err)
	}
	result, err := svc.CompleteEnrollmentSMS(context.Background(), EnrollmentSMSCompleteInput{
		ChallengeID: start.ChallengeID, Code: driver.code, DisplayName: "SMS Enrolled",
	})
	if err != nil {
		t.Fatalf("CompleteEnrollmentSMS: %v", err)
	}
	if result.User.ID() == "" || result.LoginTicket == "" {
		t.Fatalf("result = %+v", result)
	}
	assertEnrollmentAuditUsesAppActor(t, audit)
	if _, ok := aliases.byKey["global:phone:+8613800138000"]; !ok {
		t.Fatalf("aliases = %+v", aliases.byKey)
	}
	second, err := svc.StartEnrollmentSMS(context.Background(), SMSStartInput{Phone: "+8613800138000", ProviderKey: "sms-test"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CompleteEnrollmentSMS(context.Background(), EnrollmentSMSCompleteInput{
		ChallengeID: second.ChallengeID, Code: driver.code, DisplayName: "Duplicate",
	}); !errors.Is(err, domain.ErrAuthnConflict) {
		t.Fatalf("duplicate SMS enrollment err = %v", err)
	}
	if _, err := svc.CompleteEnrollmentSMS(context.Background(), EnrollmentSMSCompleteInput{}); err == nil {
		t.Fatal("empty SMS enrollment completion must fail")
	}
	if _, err := svc.CompleteEnrollmentSMS(context.Background(), EnrollmentSMSCompleteInput{
		ChallengeID: "missing", Code: "123456", DisplayName: "Missing",
	}); err == nil {
		t.Fatal("missing SMS enrollment challenge must fail")
	}
	wrong, err := svc.StartEnrollmentSMS(context.Background(), SMSStartInput{Phone: "+8613800138001", ProviderKey: "sms-test"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CompleteEnrollmentSMS(context.Background(), EnrollmentSMSCompleteInput{
		ChallengeID: wrong.ChallengeID, Code: "wrong", DisplayName: "Wrong",
	}); err == nil {
		t.Fatal("wrong SMS enrollment code must fail")
	}
}
