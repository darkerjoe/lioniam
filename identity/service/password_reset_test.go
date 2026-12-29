// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: identity/service generic password reset tests
// +----------------------------------------------------------------------
package service

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	auditdomain "github.com/darkerjoe/lioniam/audit/domain"
	"github.com/darkerjoe/lioniam/identity/authn"
	"github.com/darkerjoe/lioniam/identity/domain"
	passworddriver "github.com/darkerjoe/lioniam/identity/infra/authn/password"
	"github.com/darkerjoe/lioniam/platform/clock"
)

func TestGenericPasswordReset(t *testing.T) {
	now := time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC)
	user, err := domain.NewUser(domain.NewUserParams{
		ID: "019b0000-0000-7000-8000-000000003001", Email: "reset-generic@example.com",
		DisplayName: "Reset Generic", Status: domain.UserActive, CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	users := &fakeUsers{byID: map[string]domain.User{user.ID(): user}, byEmail: map[string]string{"reset-generic@example.com": user.ID()}}
	authenticators := &fakeAuthenticators{byID: map[string]domain.Authenticator{}}
	outbox := &fakeOutbox{}
	registry := authn.NewRegistry()
	if err := registry.Register(passworddriver.New()); err != nil {
		t.Fatal(err)
	}
	svc, err := NewAuthentication(AuthenticationOptions{
		Users: users, Authenticators: authenticators, Aliases: &fakeAliases{byKey: map[string]domain.IdentityAlias{}},
		Challenges: &smsChallenges{byID: map[string]domain.AuthChallenge{}}, Providers: &fakeProviders{},
		Sessions: &fakeSessions{byHash: map[string]domain.Session{}, byID: map[string]domain.Session{}},
		Tx:       fakeTx{}, Outbox: outbox, Audit: &fakeAudit{}, Registry: registry,
		Throttle: &fakeThrottle{failures: map[string]int{}, blocked: map[string]bool{}},
		Clock:    clock.Fixed{At: now}, AuthUIBaseURL: "https://iam.example/auth",
		PasswordResetTTL: 30 * time.Minute, ResetMaxAttempts: 5, ResetWindow: 15 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.RequestPasswordReset(context.Background(), "Missing@Example.com", "127.0.0.1"); err != nil {
		t.Fatalf("unknown reset request must be accepted: %v", err)
	}
	if err := svc.RequestPasswordReset(context.Background(), "reset-generic@example.com", "127.0.0.1"); err != nil {
		t.Fatalf("RequestPasswordReset: %v", err)
	}
	if len(outbox.events) == 0 {
		t.Fatal("reset must enqueue email")
	}
	var payload auditdomain.EmailSendPayload
	if err := json.Unmarshal(outbox.events[len(outbox.events)-1].Payload, &payload); err != nil {
		t.Fatal(err)
	}
	token := tokenFromEmail(t, payload)
	if err := svc.ResetPassword(context.Background(), token, "new valid password 123"); err != nil {
		t.Fatalf("ResetPassword: %v", err)
	}
	if len(authenticators.byID) != 1 {
		t.Fatalf("password authenticator count = %d", len(authenticators.byID))
	}
	if err := svc.ResetPassword(context.Background(), token, "new valid password 456"); err == nil {
		t.Fatal("reusing reset token must fail")
	}
	if err := svc.ResetPassword(context.Background(), "invalid-token", "new valid password 123"); err == nil {
		t.Fatal("malformed reset token must fail")
	}
	if err := svc.RequestPasswordReset(context.Background(), "", ""); err != nil {
		t.Fatalf("invalid email must be accepted without disclosure: %v", err)
	}
	if err := svc.ResetPassword(context.Background(), "missing.token", "new valid password 123"); err == nil {
		t.Fatal("missing reset challenge must fail")
	}
}
