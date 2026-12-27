// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Identity admin and bootstrap use case coverage tests
// +----------------------------------------------------------------------
package service

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	auditdomain "github.com/darkerjoe/lioniam/audit/domain"
	"github.com/darkerjoe/lioniam/identity/domain"
)

type identityAdminAudit struct {
	events []auditdomain.AuditEvent
	err    error
}

func (a *identityAdminAudit) Record(_ context.Context, event auditdomain.AuditEvent) error {
	if a.err != nil {
		return a.err
	}
	a.events = append(a.events, event)
	return nil
}

type identityAdminRefresh struct {
	calls []string
	err   error
}

func (r *identityAdminRefresh) RevokeByUserID(_ context.Context, userID, reason string, _ time.Time) error {
	if r.err != nil {
		return r.err
	}
	r.calls = append(r.calls, userID+":"+reason)
	return nil
}

var identityAdminNow = time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)

func identityAdminUser(t *testing.T, id, email string, status domain.UserStatus) domain.User {
	t.Helper()
	user, err := domain.NewUser(domain.NewUserParams{
		ID: id, Email: email, DisplayName: "Admin User", Status: status,
		CreatedAt: identityAdminNow, UpdatedAt: identityAdminNow,
	})
	if err != nil {
		t.Fatalf("new user: %v", err)
	}
	return user
}

func identityAdminFixture(t *testing.T) (*AuthService, *fakeUsers, *fakeCredentials, *fakeSessions, *fakeRegistrations, *fakeOutbox, *identityAdminAudit, *identityAdminRefresh) {
	t.Helper()
	svc, outbox, _, registrations, sessions, _ := newTestService(t)
	users := svc.opts.Users.(*fakeUsers)
	credentials := svc.opts.Credentials.(*fakeCredentials)
	audit := &identityAdminAudit{}
	refresh := &identityAdminRefresh{}
	svc.opts.Audit = audit
	svc.opts.RefreshTokens = refresh
	return svc, users, credentials, sessions, registrations, outbox, audit, refresh
}

func TestIdentityUpdateUserProfileCoverage(t *testing.T) {
	ctx := context.Background()
	svc, users, _, _, _, outbox, audit, _ := identityAdminFixture(t)
	user := identityAdminUser(t, "019b0000-0000-7000-8000-000000007001", "profile@example.com", domain.UserActive)
	if err := users.Create(ctx, user); err != nil {
		t.Fatalf("create user: %v", err)
	}
	if _, err := svc.UpdateUserProfile(ctx, "not-a-uuid", "actor", UpdateUserProfileInput{}); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("invalid user id err = %v", err)
	}
	empty := ""
	long := strings.Repeat("x", 101)
	invalidLocale := "not a locale"
	invalidTimezone := "Mars/Phobos"
	for name, input := range map[string]UpdateUserProfileInput{
		"empty display name": {DisplayName: &empty},
		"long display name":  {DisplayName: &long},
		"invalid locale":     {Locale: &invalidLocale},
		"invalid timezone":   {Timezone: &invalidTimezone},
		"invalid claims":     {ProfileClaims: []byte(`{`)},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := svc.UpdateUserProfile(ctx, user.ID(), "actor", input); err == nil {
				t.Fatal("invalid profile update must fail")
			}
		})
	}
	displayName := "Updated Name"
	locale := "en-US"
	timezone := "UTC"
	updated, err := svc.UpdateUserProfile(ctx, user.ID(), "actor", UpdateUserProfileInput{
		DisplayName: &displayName, Locale: &locale, Timezone: &timezone,
		ProfileClaims: []byte(`{"given_name":"Alice"}`),
	})
	if err != nil {
		t.Fatalf("UpdateUserProfile: %v", err)
	}
	if updated.DisplayName() != displayName || updated.Locale() != locale || updated.Timezone() != timezone ||
		updated.ProfileClaims().GivenName != "Alice" {
		t.Fatalf("updated user = %+v", updated)
	}
	if len(outbox.events) == 0 || len(audit.events) == 0 || audit.events[0].Action != "user.profile.updated" {
		t.Fatalf("profile side effects outbox=%d audit=%+v", len(outbox.events), audit.events)
	}
	if _, err := svc.UpdateUserProfile(ctx, "019b0000-0000-7000-8000-000000007099", "actor", UpdateUserProfileInput{DisplayName: &displayName}); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("missing user err = %v", err)
	}
	for localeValue, want := range map[string]bool{
		"": true, "en": true, "en-US": true, "zh-Hans-CN": true,
		"1en": false, "en_US": false, "language-tag-longer-than-thirty-five-characters": false,
	} {
		if got := validLocale(localeValue); got != want {
			t.Fatalf("validLocale(%q) = %v, want %v", localeValue, got, want)
		}
	}
}

func TestIdentityUserAdminCoverage(t *testing.T) {
	ctx := context.Background()
	svc, users, _, sessions, _, _, audit, refresh := identityAdminFixture(t)
	active := identityAdminUser(t, "019b0000-0000-7000-8000-000000007011", "active@example.com", domain.UserActive)
	disabled := identityAdminUser(t, "019b0000-0000-7000-8000-000000007012", "disabled@example.com", domain.UserDisabled)
	pending := identityAdminUser(t, "019b0000-0000-7000-8000-000000007013", "pending@example.com", domain.UserPending)
	pendingDeletion := identityAdminUser(t, "019b0000-0000-7000-8000-000000007014", "pending-deletion@example.com", domain.UserPendingDeletion)
	deleted := identityAdminUser(t, "019b0000-0000-7000-8000-000000007015", "deleted@example.com", domain.UserDeleted)
	for _, user := range []domain.User{active, disabled, pending, pendingDeletion, deleted} {
		if err := users.Create(ctx, user); err != nil {
			t.Fatalf("create user: %v", err)
		}
	}
	if _, _, err := svc.ListUsers(ctx, "", "invalid", 0, 0); err == nil {
		t.Fatal("invalid user status must fail")
	}
	if list, total, err := svc.ListUsers(ctx, "active", "active", 1000, -1); err != nil || total < 1 || len(list) == 0 {
		t.Fatalf("ListUsers total=%d len=%d err=%v", total, len(list), err)
	}
	if _, err := svc.GetUser(ctx, "not-a-uuid"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("GetUser invalid id err = %v", err)
	}
	if got, err := svc.GetUser(ctx, active.ID()); err != nil || got.ID() != active.ID() {
		t.Fatalf("GetUser = %+v, %v", got, err)
	}
	if _, err := svc.GetUser(ctx, "019b0000-0000-7000-8000-000000007099"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("GetUser missing err = %v", err)
	}

	session := domain.Session{
		ID: "019b0000-0000-7000-8000-000000007021", TokenHash: "admin-session-hash", UserID: active.ID(),
		AuthenticatedAt: identityAdminNow, CreatedAt: identityAdminNow, LastSeenAt: identityAdminNow,
		IdleExpiresAt: identityAdminNow.Add(time.Hour), AbsoluteExpiresAt: identityAdminNow.Add(12 * time.Hour),
	}
	if err := sessions.Create(ctx, session); err != nil {
		t.Fatalf("create session: %v", err)
	}
	if err := svc.DisableUser(ctx, active.ID(), "actor"); err != nil {
		t.Fatalf("DisableUser: %v", err)
	}
	if got := users.byID[active.ID()]; got.Status() != domain.UserDisabled {
		t.Fatalf("disabled user status = %s", got.Status())
	}
	if sessions.byID[session.ID].RevokedAt == nil || len(refresh.calls) != 1 {
		t.Fatalf("disable side effects session=%+v refresh=%+v", sessions.byID[session.ID], refresh.calls)
	}
	if len(audit.events) == 0 || audit.events[0].Action != "user.disabled" {
		t.Fatalf("disable audit = %+v", audit.events)
	}
	auditCount := len(audit.events)
	if err := svc.DisableUser(ctx, active.ID(), "actor"); err != nil {
		t.Fatalf("idempotent DisableUser: %v", err)
	}
	if len(audit.events) != auditCount {
		t.Fatal("idempotent disable must not write audit")
	}
	for _, id := range []string{pendingDeletion.ID(), deleted.ID()} {
		if err := svc.DisableUser(ctx, id, "actor"); err == nil {
			t.Fatalf("DisableUser(%s) must fail", id)
		}
	}
	if err := svc.DisableUser(ctx, "019b0000-0000-7000-8000-000000007099", "actor"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("DisableUser missing err = %v", err)
	}

	if err := svc.EnableUser(ctx, active.ID(), "actor"); err != nil {
		t.Fatalf("EnableUser: %v", err)
	}
	if got := users.byID[active.ID()]; got.Status() != domain.UserActive {
		t.Fatalf("enabled user status = %s", got.Status())
	}
	auditCount = len(audit.events)
	if err := svc.EnableUser(ctx, active.ID(), "actor"); err != nil {
		t.Fatalf("idempotent EnableUser: %v", err)
	}
	if len(audit.events) != auditCount {
		t.Fatal("idempotent enable must not write audit")
	}
	if err := svc.EnableUser(ctx, pending.ID(), "actor"); err == nil {
		t.Fatal("EnableUser on pending user must fail")
	}
	if err := svc.EnableUser(ctx, pendingDeletion.ID(), "actor"); err == nil {
		t.Fatal("EnableUser on pending-deletion user must fail")
	}
	if err := svc.EnableUser(ctx, "019b0000-0000-7000-8000-000000007099", "actor"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("EnableUser missing err = %v", err)
	}

	if err := svc.RequestUserDeletion(ctx, active.ID(), "actor"); err != nil {
		t.Fatalf("RequestUserDeletion: %v", err)
	}
	if got := users.byID[active.ID()]; got.Status() != domain.UserPendingDeletion {
		t.Fatalf("deletion user status = %s", got.Status())
	}
	if err := svc.RequestUserDeletion(ctx, active.ID(), "actor"); err != nil {
		t.Fatalf("idempotent RequestUserDeletion: %v", err)
	}
	if err := svc.RequestUserDeletion(ctx, deleted.ID(), "actor"); err != nil {
		t.Fatalf("RequestUserDeletion deleted user: %v", err)
	}
	if err := svc.RequestUserDeletion(ctx, "019b0000-0000-7000-8000-000000007099", "actor"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("RequestUserDeletion missing err = %v", err)
	}
}

func TestIdentityRegistrationAdminCoverage(t *testing.T) {
	ctx := context.Background()
	svc, _, _, _, registrations, _, _, _ := identityAdminFixture(t)
	if _, _, err := svc.ListRegistrationRequests(ctx, "invalid", "", 0, 0); err == nil {
		t.Fatal("invalid registration status must fail")
	}
	if _, _, err := svc.ListRegistrationRequests(ctx, "", "not-a-uuid", 0, 0); err == nil {
		t.Fatal("invalid tenant id must fail")
	}
	request := domain.RegistrationRequest{
		ID: "019b0000-0000-7000-8000-000000007031", Email: "registrations@example.com", DisplayName: "Registrations",
		Status: domain.RegistrationPendingReview, CreatedAt: identityAdminNow, UpdatedAt: identityAdminNow,
	}
	registrations.byID[request.ID] = request
	if list, total, err := svc.ListRegistrationRequests(ctx, string(domain.RegistrationPendingReview), "", 0, -1); err != nil || total != 1 || len(list) != 1 {
		t.Fatalf("ListRegistrationRequests total=%d len=%d err=%v", total, len(list), err)
	}
	if _, err := svc.GetRegistrationRequest(ctx, "not-a-uuid"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("GetRegistrationRequest invalid id err = %v", err)
	}
	if got, err := svc.GetRegistrationRequest(ctx, request.ID); err != nil || got.ID != request.ID {
		t.Fatalf("GetRegistrationRequest = %+v, %v", got, err)
	}
	if _, err := svc.GetRegistrationRequest(ctx, "019b0000-0000-7000-8000-000000007099"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("GetRegistrationRequest missing err = %v", err)
	}
}

func TestIdentityRecordAuditAndBootstrapCoverage(t *testing.T) {
	ctx := context.Background()
	svc, users, credentials, _, _, outbox, audit, _ := identityAdminFixture(t)
	if err := svc.recordAudit(ctx, auditdomain.AuditEvent{}); err != nil {
		t.Fatalf("recordAudit defaults: %v", err)
	}
	if len(audit.events) != 1 || audit.events[0].ID == "" || audit.events[0].OccurredAt.IsZero() ||
		audit.events[0].ActorType != "system" || audit.events[0].Result != "success" {
		t.Fatalf("default audit event = %+v", audit.events)
	}
	svc.opts.Audit = nil
	if err := svc.recordAudit(ctx, auditdomain.AuditEvent{}); err != nil {
		t.Fatalf("recordAudit without writer: %v", err)
	}
	svc.opts.Audit = audit

	if _, err := svc.BootstrapActiveUser(ctx, "not-an-email", "Bootstrap", "correct horse battery staple"); err == nil {
		t.Fatal("invalid bootstrap email must fail")
	}
	if _, err := svc.BootstrapActiveUser(ctx, "bootstrap@example.com", strings.Repeat("x", 101), "correct horse battery staple"); err == nil {
		t.Fatal("oversized display name must fail")
	}
	if _, err := svc.BootstrapActiveUser(ctx, "bootstrap@example.com", "Bootstrap", "short"); err == nil {
		t.Fatal("weak bootstrap password must fail")
	}
	bootstrapped, err := svc.BootstrapActiveUser(ctx, "Bootstrap@Example.com", "", "correct horse battery staple")
	if err != nil {
		t.Fatalf("BootstrapActiveUser: %v", err)
	}
	if bootstrapped.Status() != domain.UserActive || bootstrapped.EmailVerifiedAt() == nil || bootstrapped.DisplayName() != "bootstrap" {
		t.Fatalf("bootstrapped user = %+v", bootstrapped)
	}
	if credential, ok := credentials.byUser[bootstrapped.ID()]; !ok || credential.Type != "password" || credential.Status != "active" {
		t.Fatalf("bootstrapped credential = %+v, present=%v", credential, ok)
	}
	if len(outbox.events) == 0 || len(audit.events) == 0 || audit.events[len(audit.events)-1].Action != "user.bootstrapped" {
		t.Fatalf("bootstrap side effects outbox=%d audit=%+v", len(outbox.events), audit.events)
	}
	if _, err := users.FindByEmail(ctx, "bootstrap@example.com"); err != nil {
		t.Fatalf("bootstrapped user missing: %v", err)
	}
	if _, err := svc.BootstrapActiveUser(ctx, "bootstrap@example.com", "Bootstrap", "correct horse battery staple"); err == nil {
		t.Fatal("existing bootstrap email must conflict")
	}
}
