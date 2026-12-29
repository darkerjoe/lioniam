// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: identity/service invitation activation tests
// +----------------------------------------------------------------------
package service

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/darkerjoe/lioniam/identity/authn"
	"github.com/darkerjoe/lioniam/identity/domain"
	passworddriver "github.com/darkerjoe/lioniam/identity/infra/authn/password"
	"github.com/darkerjoe/lioniam/platform/clock"
	tenancydomain "github.com/darkerjoe/lioniam/tenancy/domain"
)

func TestInvitationActivationFailures(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC)
	registry := authn.NewRegistry()
	if err := registry.Register(passworddriver.New()); err != nil {
		t.Fatal(err)
	}
	users := &fakeUsers{byID: map[string]domain.User{}, byEmail: map[string]string{}}
	svc, err := NewAuthentication(AuthenticationOptions{
		Users: users, Authenticators: &fakeAuthenticators{byID: map[string]domain.Authenticator{}},
		Aliases:    &fakeAliases{byKey: map[string]domain.IdentityAlias{}},
		Challenges: &smsChallenges{byID: map[string]domain.AuthChallenge{}}, Providers: &fakeProviders{},
		Sessions: &fakeSessions{byHash: map[string]domain.Session{}, byID: map[string]domain.Session{}},
		Tx:       fakeTx{}, Outbox: &fakeOutbox{}, Audit: &fakeAudit{}, Registry: registry,
		Throttle: &fakeThrottle{failures: map[string]int{}, blocked: map[string]bool{}},
		Clock:    clock.Fixed{At: now},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.ActivateInvitation(ctx, "invitation-token", "invalid"); err == nil {
		t.Fatal("invalid invitation password must fail")
	}
	if err := svc.ActivateInvitation(ctx, "invitation-token", "valid password 123"); err == nil {
		t.Fatal("activation without invitation must fail")
	}
	svc.opts.Invitations = &fakeInvitationService{findErr: errors.New("invitation store failed")}
	if err := svc.ActivateInvitation(ctx, "invitation-token", "valid password 123"); err == nil {
		t.Fatal("invitation lookup error must fail")
	}
	existing, err := domain.NewUser(domain.NewUserParams{
		ID: "019b0000-0000-7000-8000-000000002001", Email: "existing-invite@example.com",
		DisplayName: "Existing", Status: domain.UserActive, CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	users.byEmail[existing.Email()] = existing.ID()
	users.byID[existing.ID()] = existing
	svc.opts.Invitations = &fakeInvitationService{invitation: tenancydomain.Invitation{
		ID: "inv-1", TenantID: "tenant-1", Email: existing.Email(),
		Status: tenancydomain.InvitationPending, ExpiresAt: now.Add(time.Hour),
	}}
	if err := svc.ActivateInvitation(ctx, "invitation-token", "valid password 123"); err == nil {
		t.Fatal("invitation for existing email must fail")
	}
	svc.opts.Invitations = &fakeInvitationService{
		invitation: tenancydomain.Invitation{
			ID: "inv-2", TenantID: "tenant-1", Email: "accept-error@example.com",
			Status: tenancydomain.InvitationPending, ExpiresAt: now.Add(time.Hour),
		},
		acceptErr: errors.New("accept failed"),
	}
	if err := svc.ActivateInvitation(ctx, "invitation-token", "valid password 123"); err == nil {
		t.Fatal("accept invitation error must fail")
	}
	svc.opts.Invitations = &fakeInvitationService{invitation: tenancydomain.Invitation{
		ID: "inv-3", TenantID: "tenant-1", Email: "accepted@example.com",
		Status: tenancydomain.InvitationPending, ExpiresAt: now.Add(time.Hour),
	}}
	if err := svc.ActivateInvitation(ctx, "invitation-token", "valid password 123"); err != nil {
		t.Fatalf("ActivateInvitation: %v", err)
	}
	if _, err := svc.BootstrapPasswordUser(ctx, "bootstrap-generic@example.com", "Bootstrap", "valid password 123"); err != nil {
		t.Fatalf("BootstrapPasswordUser: %v", err)
	}
	if _, err := svc.BootstrapPasswordUser(ctx, "bootstrap-generic@example.com", "Bootstrap", "valid password 123"); err == nil {
		t.Fatal("duplicate bootstrap email must fail")
	}
	if _, err := svc.BootstrapPasswordUser(ctx, "invalid", "Bootstrap", "valid password 123"); err == nil {
		t.Fatal("invalid bootstrap email must fail")
	}
	if _, err := svc.BootstrapPasswordUser(ctx, "bootstrap-weak@example.com", "Bootstrap", "short"); err == nil {
		t.Fatal("weak bootstrap password must fail")
	}
	if _, err := svc.BootstrapPasswordUser(ctx, "bootstrap-long@example.com", strings.Repeat("x", 101), "valid password 123"); err == nil {
		t.Fatal("oversized bootstrap name must fail")
	}
	users.findEmailErr = errors.New("user lookup failed")
	if _, err := svc.BootstrapPasswordUser(ctx, "bootstrap-error@example.com", "Bootstrap", "valid password 123"); err == nil {
		t.Fatal("bootstrap lookup error must fail")
	}
	users.findEmailErr = nil
	svc.opts.Outbox = &fakeOutbox{err: errors.New("outbox failed")}
	if _, err := svc.BootstrapPasswordUser(ctx, "bootstrap-outbox@example.com", "Bootstrap", "valid password 123"); err == nil {
		t.Fatal("bootstrap outbox error must fail")
	}
	svc.opts.Outbox = &fakeOutbox{}
	svc.opts.Registry = authn.NewRegistry()
	if err := svc.ActivateInvitation(ctx, "invitation-token", "valid password 123"); err == nil {
		t.Fatal("activation without password driver must fail")
	}
}
