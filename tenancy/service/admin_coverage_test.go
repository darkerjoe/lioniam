// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Tenancy admin use case coverage tests
// +----------------------------------------------------------------------
package service

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	auditdomain "github.com/darkerjoe/lioniam/audit/domain"
	"github.com/darkerjoe/lioniam/platform/clock"
	"github.com/darkerjoe/lioniam/tenancy/domain"
)

type tenancyAdminUsers struct {
	byID    map[string]domain.UserSummary
	byEmail map[string]domain.UserSummary
	err     error
}

func (u *tenancyAdminUsers) ExistsByEmail(_ context.Context, email string) (bool, error) {
	if u.err != nil {
		return false, u.err
	}
	_, ok := u.byEmail[strings.ToLower(strings.TrimSpace(email))]
	return ok, nil
}

func (u *tenancyAdminUsers) FindByID(_ context.Context, id string) (domain.UserSummary, error) {
	if u.err != nil {
		return domain.UserSummary{}, u.err
	}
	user, ok := u.byID[id]
	if !ok {
		return domain.UserSummary{}, domain.ErrNotFound
	}
	return user, nil
}

func (u *tenancyAdminUsers) FindByEmail(_ context.Context, email string) (domain.UserSummary, error) {
	if u.err != nil {
		return domain.UserSummary{}, u.err
	}
	user, ok := u.byEmail[strings.ToLower(strings.TrimSpace(email))]
	if !ok {
		return domain.UserSummary{}, domain.ErrNotFound
	}
	return user, nil
}

type tenancyAdminAudit struct {
	events []auditdomain.AuditEvent
	err    error
}

func (a *tenancyAdminAudit) Record(_ context.Context, event auditdomain.AuditEvent) error {
	if a.err != nil {
		return a.err
	}
	a.events = append(a.events, event)
	return nil
}

type tenancyAdminFixture struct {
	svc         *Service
	tenants     *fakeTenants
	memberships *fakeMemberships
	invitations *fakeInvitations
	roles       *fakeRoles
	users       *tenancyAdminUsers
	audit       *tenancyAdminAudit
	outbox      *fakeOutbox
	now         time.Time
}

func newTenancyAdminFixture(t *testing.T) *tenancyAdminFixture {
	t.Helper()
	now := time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)
	fixture := &tenancyAdminFixture{
		tenants:     &fakeTenants{byID: map[string]domain.Tenant{}},
		memberships: &fakeMemberships{},
		invitations: &fakeInvitations{byID: map[string]domain.Invitation{}},
		roles:       &fakeRoles{},
		users:       &tenancyAdminUsers{byID: map[string]domain.UserSummary{}, byEmail: map[string]domain.UserSummary{}},
		audit:       &tenancyAdminAudit{},
		outbox:      &fakeOutbox{},
		now:         now,
	}
	svc, err := New(Options{
		Tenants: fixture.tenants, Memberships: fixture.memberships, Invitations: fixture.invitations,
		Users: fixture.users, Roles: fixture.roles, Audit: fixture.audit, Tx: fakeTx{},
		Outbox: fixture.outbox, Clock: clock.Fixed{At: now}, AuthUIBaseURL: "https://auth.example.com",
	})
	if err != nil {
		t.Fatalf("new tenancy service: %v", err)
	}
	fixture.svc = svc
	return fixture
}

func tenancyAdminTenant(t *testing.T, id, slug, name string, status domain.TenantStatus, now time.Time) domain.Tenant {
	t.Helper()
	tenant, err := domain.NewTenant(domain.NewTenantParams{
		ID: id, Name: name, Slug: slug, Status: status, CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("new tenant: %v", err)
	}
	return tenant
}

func tenancyAdminUserSummary(id, email, status string) domain.UserSummary {
	return domain.UserSummary{ID: id, Email: email, DisplayName: "Admin User " + id, Status: status}
}

func TestTenancyTenantAdminCoverage(t *testing.T) {
	ctx := context.Background()
	fixture := newTenancyAdminFixture(t)
	tenant := tenancyAdminTenant(t, "019b0000-0000-7000-8000-000000006001", "admin-tenant", "Admin Tenant", domain.TenantActive, fixture.now)
	fixture.tenants.byID[tenant.ID()] = tenant

	if got, err := fixture.svc.GetTenant(ctx, tenant.ID()); err != nil || got.ID() != tenant.ID() {
		t.Fatalf("GetTenant = %+v, %v", got, err)
	}
	if _, err := fixture.svc.GetTenant(ctx, "019b0000-0000-7000-8000-000000006099"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("missing tenant err = %v", err)
	}
	tenants, total, err := fixture.svc.ListTenants(ctx, string(domain.TenantActive), 0, -1)
	if err != nil || total != 1 || len(tenants) != 1 {
		t.Fatalf("ListTenants total=%d len=%d err=%v", total, len(tenants), err)
	}
	if _, _, err := fixture.svc.ListTenants(ctx, "invalid", 0, 0); err == nil {
		t.Fatal("invalid tenant status must fail")
	}
	name := "Updated Tenant"
	status := string(domain.TenantDisabled)
	updated, err := fixture.svc.UpdateTenant(ctx, tenant.ID(), UpdateTenantInput{Name: &name, Status: &status, ActorUserID: "019b0000-0000-7000-8000-000000006002"})
	if err != nil || updated.Name() != name || updated.Status() != domain.TenantDisabled {
		t.Fatalf("UpdateTenant = %+v, %v", updated, err)
	}
	if len(fixture.audit.events) == 0 || fixture.audit.events[0].Action != "tenant.updated" || len(fixture.outbox.events) == 0 {
		t.Fatalf("tenant update side effects audit=%+v outbox=%+v", fixture.audit.events, fixture.outbox.events)
	}
	if _, err := fixture.svc.UpdateTenant(ctx, "019b0000-0000-7000-8000-000000006099", UpdateTenantInput{ActorUserID: "actor"}); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("update missing tenant err = %v", err)
	}
	invalidStatus := string(domain.TenantDeleted)
	if _, err := fixture.svc.UpdateTenant(ctx, tenant.ID(), UpdateTenantInput{Status: &invalidStatus}); err == nil {
		t.Fatal("invalid update status must fail")
	}
	before := len(fixture.audit.events)
	fixture.audit.err = errors.New("audit failed")
	if _, err := fixture.svc.UpdateTenant(ctx, tenant.ID(), UpdateTenantInput{Name: &name}); err == nil {
		t.Fatal("audit failure must fail tenant update")
	}
	if len(fixture.audit.events) != before {
		t.Fatalf("failed audit appended event")
	}
	if err := fixture.svc.recordAudit(ctx, auditdomain.AuditEvent{}); err == nil {
		t.Fatal("recordAudit must propagate audit failure")
	}
}

func TestTenancyMemberAdminCoverage(t *testing.T) {
	ctx := context.Background()
	fixture := newTenancyAdminFixture(t)
	tenant := tenancyAdminTenant(t, "019b0000-0000-7000-8000-000000006011", "member-tenant", "Member Tenant", domain.TenantActive, fixture.now)
	fixture.tenants.byID[tenant.ID()] = tenant
	firstUser := tenancyAdminUserSummary("019b0000-0000-7000-8000-000000006012", "first@example.com", "active")
	secondUser := tenancyAdminUserSummary("019b0000-0000-7000-8000-000000006013", "second@example.com", "active")
	thirdUser := tenancyAdminUserSummary("019b0000-0000-7000-8000-000000006014", "third@example.com", "active")
	disabledUser := tenancyAdminUserSummary("019b0000-0000-7000-8000-000000006015", "disabled@example.com", "disabled")
	for _, user := range []domain.UserSummary{firstUser, secondUser, thirdUser, disabledUser} {
		fixture.users.byID[user.ID] = user
		fixture.users.byEmail[user.Email] = user
	}
	view, err := fixture.svc.AddMember(ctx, AddMemberInput{TenantID: tenant.ID(), UserID: firstUser.ID, ActorUserID: "actor", RoleIDs: []string{"role-1"}})
	if err != nil || view.Membership.Status != domain.MembershipActive || view.User.ID != firstUser.ID {
		t.Fatalf("AddMember by id = %+v, %v", view, err)
	}
	byEmail, err := fixture.svc.AddMember(ctx, AddMemberInput{TenantID: tenant.ID(), Email: " SECOND@Example.com "})
	if err != nil || byEmail.Membership.UserID != secondUser.ID {
		t.Fatalf("AddMember by email = %+v, %v", byEmail, err)
	}
	if _, err := fixture.svc.AddMember(ctx, AddMemberInput{TenantID: tenant.ID()}); err == nil {
		t.Fatal("AddMember without identity must fail")
	}
	if _, err := fixture.svc.AddMember(ctx, AddMemberInput{TenantID: tenant.ID(), UserID: disabledUser.ID}); err == nil {
		t.Fatal("disabled user must be rejected")
	}
	if _, err := fixture.svc.AddMember(ctx, AddMemberInput{TenantID: tenant.ID(), UserID: firstUser.ID}); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("duplicate active member err = %v", err)
	}
	if _, err := fixture.svc.AddMember(ctx, AddMemberInput{TenantID: tenant.ID(), UserID: "019b0000-0000-7000-8000-000000006099"}); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("unknown user err = %v", err)
	}
	if _, err := fixture.svc.AddMember(ctx, AddMemberInput{TenantID: "019b0000-0000-7000-8000-000000006098", UserID: thirdUser.ID}); err == nil {
		t.Fatal("missing tenant must fail AddMember")
	}
	// A previously removed membership is reactivated.
	fixture.memberships.items = append(fixture.memberships.items, domain.Membership{
		ID: "removed-membership", TenantID: tenant.ID(), UserID: thirdUser.ID, Status: domain.MembershipRemoved,
		CreatedAt: fixture.now, UpdatedAt: fixture.now,
	})
	reactivated, err := fixture.svc.AddMember(ctx, AddMemberInput{TenantID: tenant.ID(), UserID: thirdUser.ID})
	if err != nil || reactivated.Membership.Status != domain.MembershipActive || reactivated.Membership.JoinedAt == nil {
		t.Fatalf("reactivated member = %+v, %v", reactivated, err)
	}

	members, total, err := fixture.svc.ListMembers(ctx, tenant.ID(), 0, -1)
	if err != nil || total != 3 || len(members) != 3 || members[0].User.ID == "" {
		t.Fatalf("ListMembers total=%d len=%d err=%v", total, len(members), err)
	}
	if _, _, err := fixture.svc.ListMembers(ctx, "019b0000-0000-7000-8000-000000006099", 0, 0); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("ListMembers missing tenant err = %v", err)
	}
	disabledStatus := string(domain.MembershipDisabled)
	if view, err := fixture.svc.UpdateMember(ctx, UpdateMemberInput{
		TenantID: tenant.ID(), UserID: firstUser.ID, Status: &disabledStatus,
	}); err != nil || view.Membership.Status != domain.MembershipDisabled {
		t.Fatalf("UpdateMember disabled = %+v, %v", view, err)
	}
	invalidMembershipStatus := "removed"
	if _, err := fixture.svc.UpdateMember(ctx, UpdateMemberInput{
		TenantID: tenant.ID(), UserID: firstUser.ID, Status: &invalidMembershipStatus,
	}); err == nil {
		t.Fatal("invalid membership status must fail")
	}
	roleIDs := []string{"role-2"}
	if _, err := fixture.svc.UpdateMember(ctx, UpdateMemberInput{
		TenantID: tenant.ID(), UserID: firstUser.ID, RoleIDs: &roleIDs,
	}); err != nil {
		t.Fatalf("UpdateMember roles: %v", err)
	}
	if _, err := fixture.svc.UpdateMember(ctx, UpdateMemberInput{
		TenantID: tenant.ID(), UserID: "019b0000-0000-7000-8000-000000006099",
	}); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("UpdateMember missing err = %v", err)
	}
	if err := fixture.svc.RemoveMember(ctx, tenant.ID(), firstUser.ID, "actor"); err != nil {
		t.Fatalf("RemoveMember: %v", err)
	}
	if err := fixture.svc.RemoveMember(ctx, tenant.ID(), firstUser.ID, "actor"); err != nil {
		t.Fatalf("idempotent RemoveMember: %v", err)
	}
	if _, err := fixture.svc.UpdateMember(ctx, UpdateMemberInput{TenantID: tenant.ID(), UserID: firstUser.ID}); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("removed member update err = %v", err)
	}
	if err := fixture.svc.RemoveMember(ctx, tenant.ID(), "019b0000-0000-7000-8000-000000006099", "actor"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("RemoveMember missing err = %v", err)
	}
	noUsers := *fixture.svc
	noUsers.opts.Users = nil
	if _, err := noUsers.AddMember(ctx, AddMemberInput{TenantID: tenant.ID(), UserID: firstUser.ID}); err == nil {
		t.Fatal("AddMember without user directory must fail")
	}
}

func TestTenancyInvitationAdminCoverage(t *testing.T) {
	ctx := context.Background()
	fixture := newTenancyAdminFixture(t)
	tenant := tenancyAdminTenant(t, "019b0000-0000-7000-8000-000000006021", "invite-tenant", "Invite Tenant", domain.TenantActive, fixture.now)
	fixture.tenants.byID[tenant.ID()] = tenant
	invitation := domain.Invitation{
		ID: "019b0000-0000-7000-8000-000000006022", TenantID: tenant.ID(), Email: "invitee@example.com",
		TokenHash: "invite-hash", Status: domain.InvitationPending,
		ExpiresAt: fixture.now.Add(time.Hour), CreatedAt: fixture.now,
	}
	fixture.invitations.byID[invitation.ID] = invitation
	fixture.invitations.invitedRole = []string{"role-1"}

	list, total, err := fixture.svc.ListInvitations(ctx, tenant.ID(), string(domain.InvitationPending), 0, -1)
	if err != nil || total != 1 || len(list) != 1 || len(list[0].RoleIDs) != 1 {
		t.Fatalf("ListInvitations total=%d len=%d err=%v", total, len(list), err)
	}
	if _, _, err := fixture.svc.ListInvitations(ctx, tenant.ID(), "invalid", 0, 0); err == nil {
		t.Fatal("invalid invitation status must fail")
	}
	if _, _, err := fixture.svc.ListInvitations(ctx, "019b0000-0000-7000-8000-000000006099", "", 0, 0); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("ListInvitations missing tenant err = %v", err)
	}
	view, err := fixture.svc.GetInvitation(ctx, tenant.ID(), invitation.ID)
	if err != nil || view.ID != invitation.ID || len(view.RoleIDs) != 1 {
		t.Fatalf("GetInvitation = %+v, %v", view, err)
	}
	if _, err := fixture.svc.GetInvitation(ctx, "019b0000-0000-7000-8000-000000006099", invitation.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("GetInvitation tenant mismatch err = %v", err)
	}
	if _, err := fixture.svc.GetInvitation(ctx, tenant.ID(), "019b0000-0000-7000-8000-000000006099"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("GetInvitation missing err = %v", err)
	}
	revoked, err := fixture.svc.RevokeInvitation(ctx, tenant.ID(), invitation.ID, "actor")
	if err != nil || revoked.Status != domain.InvitationRevoked {
		t.Fatalf("RevokeInvitation = %+v, %v", revoked, err)
	}
	if len(fixture.audit.events) == 0 || fixture.audit.events[0].Action != "invitation.revoked" {
		t.Fatalf("revoke audit events = %+v", fixture.audit.events)
	}
	if _, err := fixture.svc.RevokeInvitation(ctx, tenant.ID(), invitation.ID, "actor"); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("second revoke err = %v", err)
	}
	if _, err := fixture.svc.RevokeInvitation(ctx, "019b0000-0000-7000-8000-000000006099", invitation.ID, "actor"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("revoke tenant mismatch err = %v", err)
	}
	if _, err := fixture.svc.RevokeInvitation(ctx, tenant.ID(), "019b0000-0000-7000-8000-000000006099", "actor"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("revoke missing invitation err = %v", err)
	}
	if actorTypeFor("") != "system" || actorTypeFor("user") != "user" {
		t.Fatal("actorTypeFor result is wrong")
	}
	if got := string(auditMetadata(map[string]any{"a": 1})); got != `{"a":1}` {
		t.Fatalf("auditMetadata = %q", got)
	}
	noAudit := *fixture.svc
	noAudit.opts.Audit = nil
	if err := noAudit.recordAudit(ctx, auditdomain.AuditEvent{}); err != nil {
		t.Fatalf("recordAudit without writer: %v", err)
	}
}
