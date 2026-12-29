// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: identity/service 邮箱绑定失败分支
// +----------------------------------------------------------------------
package service

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"testing"
	"time"

	"github.com/darkerjoe/lioniam/identity/authn"
	"github.com/darkerjoe/lioniam/identity/domain"
	"github.com/darkerjoe/lioniam/platform/clock"
)

type emailBindingFixture struct {
	svc            *AuthenticationService
	users          *fakeUsers
	authenticators *fakeAuthenticators
	aliases        *fakeAliases
	challenges     *smsChallenges
	outbox         *fakeOutbox
	audit          *fakeAudit
	throttle       *fakeThrottle
	userID         string
}

func newEmailBindingFixture(t *testing.T, now time.Time) *emailBindingFixture {
	t.Helper()
	userID := "019b0000-0000-7000-8000-000000001401"
	user, err := domain.NewUser(domain.NewUserParams{
		ID: userID, DisplayName: "Email Failure", Status: domain.UserActive, CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	users := &fakeUsers{byID: map[string]domain.User{userID: user}, byEmail: map[string]string{}}
	authenticators := &fakeAuthenticators{byID: map[string]domain.Authenticator{}}
	aliases := &fakeAliases{byKey: map[string]domain.IdentityAlias{}}
	challenges := &smsChallenges{byID: map[string]domain.AuthChallenge{}}
	outbox := &fakeOutbox{}
	audit := &fakeAudit{}
	throttle := &fakeThrottle{failures: map[string]int{}, blocked: map[string]bool{}}
	svc, err := NewAuthentication(AuthenticationOptions{
		Users: users, Authenticators: authenticators, Aliases: aliases, Challenges: challenges,
		Providers: &fakeProviders{}, Sessions: &fakeSessions{byHash: map[string]domain.Session{}, byID: map[string]domain.Session{}},
		Tx: fakeTx{}, Outbox: outbox, Audit: audit, Registry: authn.NewRegistry(),
		Throttle: throttle, Clock: clock.Fixed{At: now}, OTP: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	return &emailBindingFixture{
		svc: svc, users: users, authenticators: authenticators, aliases: aliases,
		challenges: challenges, outbox: outbox, audit: audit, throttle: throttle, userID: userID,
	}
}

func (f *emailBindingFixture) start(t *testing.T, email string) (string, string) {
	t.Helper()
	result, err := f.svc.StartEmailBinding(context.Background(), EmailBindingStartInput{
		UserID: f.userID, Email: email, IP: "127.0.0.1",
	})
	if err != nil {
		t.Fatalf("StartEmailBinding: %v", err)
	}
	code := regexp.MustCompile(`\d{6}`).FindString(f.outbox.lastEmail().Text)
	if code == "" {
		t.Fatal("verification code not found")
	}
	return result.ChallengeID, code
}

func TestEmailBindingStartFailureBranches(t *testing.T) {
	now := time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC)
	if _, err := newEmailBindingFixture(t, now).svc.StartEmailBinding(context.Background(), EmailBindingStartInput{}); err == nil {
		t.Fatal("empty start input must fail")
	}
	for _, testCase := range []struct {
		name  string
		setup func(*emailBindingFixture)
	}{
		{name: "missing user", setup: func(f *emailBindingFixture) {
			delete(f.users.byID, f.userID)
		}},
		{name: "disabled user", setup: func(f *emailBindingFixture) {
			user := f.users.byID[f.userID]
			updated, err := user.Disable(now)
			if err != nil {
				t.Fatal(err)
			}
			f.users.byID[f.userID] = updated
		}},
		{name: "user already has email", setup: func(f *emailBindingFixture) {
			user := f.users.byID[f.userID]
			updated, _ := user.BindEmail("existing@example.com", now)
			f.users.byID[f.userID] = updated
		}},
		{name: "alias lookup error", setup: func(f *emailBindingFixture) {
			f.aliases.findErr = errors.New("alias unavailable")
		}},
		{name: "user lookup error", setup: func(f *emailBindingFixture) {
			f.users.findEmailErr = errors.New("user unavailable")
		}},
		{name: "throttled", setup: func(f *emailBindingFixture) {
			f.throttle.blockedErr = errors.New("throttle unavailable")
		}},
		{name: "challenge create error", setup: func(f *emailBindingFixture) {
			f.challenges.createErr = errors.New("challenge unavailable")
		}},
		{name: "outbox error", setup: func(f *emailBindingFixture) {
			f.outbox.err = errors.New("outbox unavailable")
		}},
		{name: "throttle record error", setup: func(f *emailBindingFixture) {
			f.throttle.recordErr = errors.New("throttle write failed")
		}},
		{name: "audit error", setup: func(f *emailBindingFixture) {
			f.audit.err = errors.New("audit unavailable")
		}},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			f := newEmailBindingFixture(t, now)
			testCase.setup(f)
			if _, err := f.svc.StartEmailBinding(context.Background(), EmailBindingStartInput{
				UserID: f.userID, Email: "bind-failure@example.com", IP: "127.0.0.1",
			}); err == nil {
				t.Fatal("start failure must be reported")
			}
		})
	}
	if _, err := newEmailBindingFixture(t, now).svc.StartEmailBinding(context.Background(), EmailBindingStartInput{
		UserID: "missing", Email: "bind@example.com",
	}); err == nil {
		t.Fatal("missing user must fail")
	}
}

func TestEmailBindingCompleteFailureBranches(t *testing.T) {
	now := time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC)
	f := newEmailBindingFixture(t, now)
	if _, err := f.svc.CompleteEmailBinding(context.Background(), EmailBindingCompleteInput{}); err == nil {
		t.Fatal("empty completion must fail")
	}
	_, code := f.start(t, "complete-failure@example.com")
	challengeID := ""
	for id := range f.challenges.byID {
		challengeID = id
	}
	if _, err := f.svc.CompleteEmailBinding(context.Background(), EmailBindingCompleteInput{
		UserID: f.userID, ChallengeID: "missing", Code: code,
	}); err == nil {
		t.Fatal("missing challenge must fail")
	}
	f.challenges.findErr = errors.New("challenge unavailable")
	if _, err := f.svc.CompleteEmailBinding(context.Background(), EmailBindingCompleteInput{
		UserID: f.userID, ChallengeID: challengeID, Code: code,
	}); err == nil {
		t.Fatal("challenge lookup error must fail")
	}
	f.challenges.findErr = nil

	for testCaseIndex, testCase := range []struct {
		name   string
		mutate func(*emailBindingFixture, *domain.AuthChallenge)
	}{
		{name: "wrong purpose", mutate: func(_ *emailBindingFixture, item *domain.AuthChallenge) {
			item.Purpose = "login"
		}},
		{name: "wrong method", mutate: func(_ *emailBindingFixture, item *domain.AuthChallenge) {
			item.Method = authn.MethodSMS
		}},
		{name: "wrong user", mutate: func(_ *emailBindingFixture, item *domain.AuthChallenge) {
			item.UserID = "019b0000-0000-7000-8000-000000001499"
		}},
		{name: "expired", mutate: func(_ *emailBindingFixture, item *domain.AuthChallenge) {
			item.ExpiresAt = now.Add(-time.Minute)
		}},
		{name: "consumed", mutate: func(_ *emailBindingFixture, item *domain.AuthChallenge) {
			item.ConsumedAt = &now
		}},
		{name: "attempts exhausted", mutate: func(_ *emailBindingFixture, item *domain.AuthChallenge) {
			item.Attempts = item.MaxAttempts
		}},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			fresh := newEmailBindingFixture(t, now)
			_, freshCode := fresh.start(t, fmt.Sprintf("state-%d@example.com", testCaseIndex))
			var id string
			for key, item := range fresh.challenges.byID {
				id = key
				testCase.mutate(fresh, &item)
				fresh.challenges.byID[key] = item
			}
			if _, err := fresh.svc.CompleteEmailBinding(context.Background(), EmailBindingCompleteInput{
				UserID: fresh.userID, ChallengeID: id, Code: freshCode,
			}); err == nil {
				t.Fatal("invalid challenge must fail")
			}
		})
	}

	f = newEmailBindingFixture(t, now)
	_, code = f.start(t, "wrong-code@example.com")
	for key, item := range f.challenges.byID {
		challengeID = key
		item.Attempts = item.MaxAttempts - 1
		f.challenges.byID[key] = item
	}
	wrong := "000000"
	if code == wrong {
		wrong = "000001"
	}
	if _, err := f.svc.CompleteEmailBinding(context.Background(), EmailBindingCompleteInput{
		UserID: f.userID, ChallengeID: challengeID, Code: wrong,
	}); err == nil {
		t.Fatal("wrong code must fail")
	}

	f = newEmailBindingFixture(t, now)
	_, code = f.start(t, "expired-code@example.com")
	for key := range f.challenges.byID {
		challengeID = key
	}
	f.challenges.updateErr = errors.New("challenge update failed")
	wrong = "000000"
	if code == wrong {
		wrong = "000001"
	}
	if _, err := f.svc.CompleteEmailBinding(context.Background(), EmailBindingCompleteInput{
		UserID: f.userID, ChallengeID: challengeID, Code: wrong,
	}); err == nil {
		t.Fatal("wrong code with update error must fail")
	}

	f = newEmailBindingFixture(t, now)
	_, code = f.start(t, "consume-error@example.com")
	for key := range f.challenges.byID {
		challengeID = key
	}
	f.challenges.consumeErr = errors.New("consume failed")
	if _, err := f.svc.CompleteEmailBinding(context.Background(), EmailBindingCompleteInput{
		UserID: f.userID, ChallengeID: challengeID, Code: code,
	}); err == nil {
		t.Fatal("consume error must fail")
	}

	for _, testCase := range []struct {
		name  string
		setup func(*emailBindingFixture)
	}{
		{name: "user missing", setup: func(f *emailBindingFixture) { delete(f.users.byID, f.userID) }},
		{name: "user email conflict", setup: func(f *emailBindingFixture) {
			user := f.users.byID[f.userID]
			updated, _ := user.BindEmail("other@example.com", now)
			f.users.byID[f.userID] = updated
		}},
		{name: "alias conflict", setup: func(f *emailBindingFixture) {
			f.aliases.byKey["global:email:complete-failure@example.com"] = domain.IdentityAlias{
				ID: "alias-conflict", UserID: "019b0000-0000-7000-8000-000000001498",
				Namespace: "global", AliasType: "email", AliasValue: "complete-failure@example.com",
			}
		}},
		{name: "invalid challenge identifier", setup: func(f *emailBindingFixture) {
			for key, item := range f.challenges.byID {
				item.Identifier = "invalid"
				f.challenges.byID[key] = item
			}
		}},
		{name: "alias lookup error", setup: func(f *emailBindingFixture) {
			f.aliases.findErr = errors.New("alias unavailable")
		}},
		{name: "user lookup error", setup: func(f *emailBindingFixture) {
			f.users.findEmailErr = errors.New("user unavailable")
		}},
		{name: "authenticator create error", setup: func(f *emailBindingFixture) {
			f.authenticators.createErr = errors.New("authenticator unavailable")
		}},
		{name: "alias create error", setup: func(f *emailBindingFixture) {
			f.aliases.createErr = errors.New("alias unavailable")
		}},
		{name: "user update error", setup: func(f *emailBindingFixture) {
			f.users.updateErr = errors.New("user unavailable")
		}},
		{name: "audit error", setup: func(f *emailBindingFixture) {
			f.audit.err = errors.New("audit unavailable")
		}},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			fresh := newEmailBindingFixture(t, now)
			_, freshCode := fresh.start(t, "complete-failure@example.com")
			var id string
			for key := range fresh.challenges.byID {
				id = key
			}
			testCase.setup(fresh)
			if _, err := fresh.svc.CompleteEmailBinding(context.Background(), EmailBindingCompleteInput{
				UserID: fresh.userID, ChallengeID: id, Code: freshCode,
			}); err == nil {
				t.Fatal("completion failure must be reported")
			}
		})
	}
}
