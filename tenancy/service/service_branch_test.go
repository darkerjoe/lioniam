// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Tenancy service failure-branch coverage tests
// +----------------------------------------------------------------------
package service

import (
	"context"
	"errors"
	"testing"
	"time"

	auditdomain "github.com/darkerjoe/lioniam/audit/domain"
	"github.com/darkerjoe/lioniam/platform/clock"
	"github.com/darkerjoe/lioniam/platform/ids"
	"github.com/darkerjoe/lioniam/tenancy/domain"
)

type tenancyBranchAudit struct {
	err    error
	events []auditdomain.AuditEvent
}

func (a *tenancyBranchAudit) Record(_ context.Context, event auditdomain.AuditEvent) error {
	if a.err != nil {
		return a.err
	}
	a.events = append(a.events, event)
	return nil
}

type tenancyBranchFixture struct {
	svc         *Service
	tenants     *fakeTenants
	memberships *fakeMemberships
	invitations *fakeInvitations
	users       *fakeUsers
	roles       *fakeRoles
	audit       *tenancyBranchAudit
	outbox      *fakeOutbox
	throttle    *fakeThrottle
}

func newTenancyBranchFixture(t *testing.T) *tenancyBranchFixture {
	t.Helper()
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	tenants := &fakeTenants{byID: map[string]domain.Tenant{}}
	memberships := &fakeMemberships{}
	invitations := &fakeInvitations{byID: map[string]domain.Invitation{}}
	users := &fakeUsers{emails: map[string]bool{}}
	roles := &fakeRoles{}
	audit := &tenancyBranchAudit{}
	outbox := &fakeOutbox{}
	throttle := &fakeThrottle{failures: map[string]int{}, blocked: map[string]bool{}}
	svc, err := New(Options{
		Tenants: tenants, Memberships: memberships, Invitations: invitations, Users: users, Roles: roles,
		Audit: audit, Tx: fakeTx{}, Outbox: outbox, Throttle: throttle, Clock: clock.Fixed{At: now},
		AuthUIBaseURL: "https://iam.example.com/auth", InvitationTTL: time.Hour,
		InvitationMaxAttempts: 5, InvitationWindow: time.Minute,
	})
	if err != nil {
		t.Fatalf("new tenancy service: %v", err)
	}
	return &tenancyBranchFixture{
		svc: svc, tenants: tenants, memberships: memberships, invitations: invitations, users: users,
		roles: roles, audit: audit, outbox: outbox, throttle: throttle,
	}
}

func (f *tenancyBranchFixture) seedTenant(t *testing.T, slug string, status domain.TenantStatus) domain.Tenant {
	t.Helper()
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	tenant, err := domain.NewTenant(domain.NewTenantParams{
		ID: ids.MustNew(), Name: "Branch Tenant", Slug: slug, Status: status,
		CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("new tenant: %v", err)
	}
	f.tenants.byID[tenant.ID()] = tenant
	return tenant
}

func TestTenancyBranchNewAndCreateTenant(t *testing.T) {
	if _, err := New(Options{}); err == nil {
		t.Fatal("empty options must fail")
	}
	base := newTenancyBranchFixture(t)
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	complete := Options{
		Tenants: base.tenants, Memberships: base.memberships, Invitations: base.invitations,
		Tx: fakeTx{}, Outbox: base.outbox, Clock: clock.Fixed{At: now}, AuthUIBaseURL: "https://iam.example.com/auth",
	}
	for name, mutate := range map[string]func(*Options){
		"tenants":     func(o *Options) { o.Tenants = nil },
		"memberships": func(o *Options) { o.Memberships = nil },
		"invitations": func(o *Options) { o.Invitations = nil },
		"tx":          func(o *Options) { o.Tx = nil },
		"outbox":      func(o *Options) { o.Outbox = nil },
		"auth url":    func(o *Options) { o.AuthUIBaseURL = "" },
	} {
		opts := complete
		mutate(&opts)
		if _, err := New(opts); err == nil {
			t.Fatalf("New without %s must fail", name)
		}
	}
	if _, err := New(complete); err != nil {
		t.Fatalf("New complete: %v", err)
	}
	ctx := context.Background()
	f := newTenancyBranchFixture(t)
	if _, err := f.svc.CreateTenant(ctx, CreateTenantInput{Name: "", Slug: "valid"}); err == nil {
		t.Fatal("invalid tenant name must fail")
	}
	f.tenants.createErr = errors.New("create failed")
	if _, err := f.svc.CreateTenant(ctx, CreateTenantInput{Name: "Create", Slug: "create-error"}); err == nil {
		t.Fatal("tenant create error must fail")
	}
	f.tenants.createErr = nil
	f.outbox.err = errors.New("outbox failed")
	if _, err := f.svc.CreateTenant(ctx, CreateTenantInput{Name: "Create", Slug: "outbox-error"}); err == nil {
		t.Fatal("tenant outbox error must fail")
	}
	f.outbox.err = nil
	f.roles.provisionErr = errors.New("provision failed")
	if _, err := f.svc.CreateTenant(ctx, CreateTenantInput{Name: "Create", Slug: "provision-error"}); err == nil {
		t.Fatal("tenant provision error must fail")
	}
	f.roles.provisionErr = nil
	f.audit.err = errors.New("audit failed")
	if _, err := f.svc.CreateTenant(ctx, CreateTenantInput{Name: "Create", Slug: "audit-error"}); err == nil {
		t.Fatal("tenant audit error must fail")
	}
	f.audit.err = nil
}

func TestTenancyBranchInviteFailures(t *testing.T) {
	ctx := context.Background()
	f := newTenancyBranchFixture(t)
	tenant := f.seedTenant(t, "invite-tenant", domain.TenantActive)
	if _, err := f.svc.Invite(ctx, InviteInput{TenantID: tenant.ID(), Email: "bad-email"}); err == nil {
		t.Fatal("invalid invitation email must fail")
	}
	f.throttle.blockedErr = errors.New("throttle failed")
	if _, err := f.svc.Invite(ctx, InviteInput{TenantID: tenant.ID(), Email: "throttle@example.com"}); err == nil {
		t.Fatal("invitation throttle error must fail")
	}
	f.throttle.blockedErr = nil
	if _, err := f.svc.Invite(ctx, InviteInput{TenantID: ids.MustNew(), Email: "missing-tenant@example.com"}); err == nil {
		t.Fatal("missing tenant invitation must fail")
	}
	f.tenants.findIDErr = errors.New("tenant lookup failed")
	if _, err := f.svc.Invite(ctx, InviteInput{TenantID: ids.MustNew(), Email: "tenant-lookup@example.com"}); err == nil {
		t.Fatal("tenant lookup error must fail")
	}
	f.tenants.findIDErr = nil
	inactive := f.seedTenant(t, "inactive-tenant", domain.TenantDisabled)
	if _, err := f.svc.Invite(ctx, InviteInput{TenantID: inactive.ID(), Email: "inactive@example.com"}); err == nil {
		t.Fatal("inactive tenant invitation must fail")
	}
	f.users.existsErr = errors.New("user lookup failed")
	if _, err := f.svc.Invite(ctx, InviteInput{TenantID: tenant.ID(), Email: "user-lookup@example.com"}); err == nil {
		t.Fatal("invitation user lookup error must fail")
	}
	f.users.existsErr = nil
	f.users.emails["existing@example.com"] = true
	if _, err := f.svc.Invite(ctx, InviteInput{TenantID: tenant.ID(), Email: "existing@example.com"}); err == nil {
		t.Fatal("already registered invitation must fail")
	}
	f.invitations.byID[ids.MustNew()] = domain.Invitation{
		ID: ids.MustNew(), TenantID: tenant.ID(), Email: "pending@example.com",
		Status: domain.InvitationPending, ExpiresAt: time.Now().Add(time.Hour),
	}
	f.invitations.byID = map[string]domain.Invitation{
		ids.MustNew(): {
			ID: ids.MustNew(), TenantID: tenant.ID(), Email: "pending@example.com",
			Status: domain.InvitationPending, ExpiresAt: time.Now().Add(time.Hour),
		},
	}
	if _, err := f.svc.Invite(ctx, InviteInput{TenantID: tenant.ID(), Email: "pending@example.com"}); err == nil {
		t.Fatal("duplicate pending invitation must fail")
	}
	f.invitations.tenantEmailFindErr = errors.New("pending lookup failed")
	if _, err := f.svc.Invite(ctx, InviteInput{TenantID: tenant.ID(), Email: "pending-error@example.com"}); err == nil {
		t.Fatal("pending invitation lookup error must fail")
	}
	f.invitations.tenantEmailFindErr = nil
	f.svc.opts.Roles = nil
	if _, err := f.svc.Invite(ctx, InviteInput{TenantID: tenant.ID(), Email: "no-roles@example.com", RoleIDs: []string{"role-1"}}); err == nil {
		t.Fatal("invitation without role service must fail")
	}
	f.svc.opts.Roles = f.roles
	f.roles.validateErr = errors.New("role validation failed")
	if _, err := f.svc.Invite(ctx, InviteInput{TenantID: tenant.ID(), Email: "bad-role@example.com", RoleIDs: []string{"role-1"}}); err == nil {
		t.Fatal("invitation role validation error must fail")
	}
	f.roles.validateErr = nil
	if _, err := f.svc.Invite(ctx, InviteInput{TenantID: tenant.ID(), Email: "short-ttl@example.com", ExpiresIn: 30 * time.Second}); err == nil {
		t.Fatal("short invitation expiry must fail")
	}
	f.invitations.createErr = errors.New("create failed")
	if _, err := f.svc.Invite(ctx, InviteInput{TenantID: tenant.ID(), Email: "create-error@example.com"}); err == nil {
		t.Fatal("invitation create error must fail")
	}
	f.invitations.createErr = nil
	f.invitations.createRoleLinksErr = errors.New("role link failed")
	if _, err := f.svc.Invite(ctx, InviteInput{TenantID: tenant.ID(), Email: "role-link-error@example.com", RoleIDs: []string{"role-1"}}); err == nil {
		t.Fatal("invitation role link error must fail")
	}
	f.invitations.createRoleLinksErr = nil
	f.outbox.err = errors.New("outbox failed")
	if _, err := f.svc.Invite(ctx, InviteInput{TenantID: tenant.ID(), Email: "outbox-error@example.com"}); err == nil {
		t.Fatal("invitation outbox error must fail")
	}
	f.outbox.err = nil
	f.audit.err = errors.New("audit failed")
	if _, err := f.svc.Invite(ctx, InviteInput{TenantID: tenant.ID(), Email: "audit-error@example.com"}); err == nil {
		t.Fatal("invitation audit error must fail")
	}
	f.audit.err = nil
	f.throttle.recordErr = errors.New("record failed")
	if _, err := f.svc.Invite(ctx, InviteInput{TenantID: tenant.ID(), Email: "record-error@example.com"}); err == nil {
		t.Fatal("invitation throttle record error must fail")
	}
	f.throttle.recordErr = nil
}

func TestTenancyBranchJoinAndAcceptFailures(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	f := newTenancyBranchFixture(t)
	if err := f.svc.JoinTenant(ctx, "", "user", now); err == nil {
		t.Fatal("empty join tenant must fail")
	}
	if err := f.svc.JoinTenant(ctx, "tenant", "", now); err == nil {
		t.Fatal("empty join user must fail")
	}
	if err := f.svc.JoinTenant(ctx, ids.MustNew(), "user", now); err == nil {
		t.Fatal("missing join tenant must fail")
	}
	f.tenants.findIDErr = errors.New("tenant lookup failed")
	if err := f.svc.JoinTenant(ctx, ids.MustNew(), "user", now); err == nil {
		t.Fatal("join tenant lookup error must fail")
	}
	f.tenants.findIDErr = nil
	inactive := f.seedTenant(t, "join-inactive", domain.TenantDisabled)
	if err := f.svc.JoinTenant(ctx, inactive.ID(), "user", now); err == nil {
		t.Fatal("join inactive tenant must fail")
	}
	active := f.seedTenant(t, "join-active", domain.TenantActive)
	f.memberships.items = append(f.memberships.items, domain.Membership{
		ID: ids.MustNew(), TenantID: active.ID(), UserID: "existing-user", Status: domain.MembershipActive,
		CreatedAt: now, UpdatedAt: now,
	})
	if err := f.svc.JoinTenant(ctx, active.ID(), "existing-user", now); err != nil {
		t.Fatalf("idempotent join: %v", err)
	}
	f.memberships.findByUserErr = errors.New("membership lookup failed")
	if err := f.svc.JoinTenant(ctx, active.ID(), "lookup-error", now); err == nil {
		t.Fatal("join membership lookup error must fail")
	}
	f.memberships.findByUserErr = nil
	f.memberships.hasHomeErr = errors.New("home lookup failed")
	if err := f.svc.JoinTenant(ctx, active.ID(), "home-error", now); err == nil {
		t.Fatal("join home lookup error must fail")
	}
	f.memberships.hasHomeErr = nil
	f.memberships.createErr = errors.New("membership create failed")
	if err := f.svc.JoinTenant(ctx, active.ID(), "create-error", now); err == nil {
		t.Fatal("join create error must fail")
	}
	f.memberships.createErr = nil
	f.roles.assignMemberErr = errors.New("member role failed")
	if err := f.svc.JoinTenant(ctx, active.ID(), "role-error", now); err == nil {
		t.Fatal("join member role error must fail")
	}
	f.roles.assignMemberErr = nil

	if err := f.svc.AcceptInvitation(ctx, domain.Invitation{}, "user", now); err == nil {
		t.Fatal("empty invitation accept must fail")
	}
	newInvitation := func() domain.Invitation {
		invitation := domain.Invitation{ID: ids.MustNew(), TenantID: active.ID(), Status: domain.InvitationPending}
		f.invitations.byID[invitation.ID] = invitation
		return invitation
	}
	invitation := newInvitation()
	f.invitations.acceptErr = errors.New("accept failed")
	if err := f.svc.AcceptInvitation(ctx, invitation, "user", now); err == nil {
		t.Fatal("invitation accept error must fail")
	}
	f.invitations.acceptErr = nil
	homeInvitation := newInvitation()
	f.memberships.hasHomeErr = errors.New("home lookup failed")
	if err := f.svc.AcceptInvitation(ctx, homeInvitation, "user-home-error", now); err == nil {
		t.Fatal("accept home lookup error must fail")
	}
	f.memberships.hasHomeErr = nil
	createInvitation := newInvitation()
	f.memberships.createErr = errors.New("membership create failed")
	if err := f.svc.AcceptInvitation(ctx, createInvitation, "user-create-error", now); err == nil {
		t.Fatal("accept membership create error must fail")
	}
	f.memberships.createErr = nil
	bindInvitation := newInvitation()
	f.roles.bindErr = errors.New("bind failed")
	if err := f.svc.AcceptInvitation(ctx, bindInvitation, "user-bind-error", now); err == nil {
		t.Fatal("accept role bind error must fail")
	}
	f.roles.bindErr = nil
	_ = f.svc.checkInviteThrottle(ctx, []string{"key"}, now)
	f.throttle.blockedErr = errors.New("throttle failed")
	if err := f.svc.checkInviteThrottle(ctx, []string{"key"}, now); err == nil {
		t.Fatal("invite throttle check error must fail")
	}
	f.throttle.blockedErr = nil
	f.throttle.blocked["key"] = true
	if err := f.svc.checkInviteThrottle(ctx, []string{"key"}, now); err == nil {
		t.Fatal("invite throttle blocked must fail")
	}
	f.throttle.blocked["key"] = false
	f.throttle.recordErr = errors.New("record failed")
	if err := f.svc.recordInviteThrottle(ctx, []string{"key"}, now); err == nil {
		t.Fatal("invite throttle record error must fail")
	}
	f.throttle.recordErr = nil
	if _, err := normalizeEmail("bad"); err == nil {
		t.Fatal("normalizeEmail bad must fail")
	}
}
