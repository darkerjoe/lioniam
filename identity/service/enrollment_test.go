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
	"testing"
	"time"

	"github.com/darkerjoe/lioniam/identity/authn"
	"github.com/darkerjoe/lioniam/identity/domain"
	passworddriver "github.com/darkerjoe/lioniam/identity/infra/authn/password"
	"github.com/darkerjoe/lioniam/platform/clock"
)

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
	svc, err := NewAuthentication(AuthenticationOptions{
		Users: users, Authenticators: authenticators, Aliases: aliases, Challenges: challenges,
		Providers: &fakeProviders{}, Sessions: sessions, Tx: fakeTx{}, Audit: &fakeAudit{},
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
	if _, ok := aliases.byKey["global:email:enrolled@example.com"]; !ok {
		t.Fatalf("aliases = %+v", aliases.byKey)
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
