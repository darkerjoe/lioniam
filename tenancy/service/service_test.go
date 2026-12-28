// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM tenancy/service/service_test
// +----------------------------------------------------------------------
package service

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	auditdomain "github.com/darkerjoe/lioniam/audit/domain"
	"github.com/darkerjoe/lioniam/platform/clock"
	"github.com/darkerjoe/lioniam/platform/crypto"
	"github.com/darkerjoe/lioniam/tenancy/domain"
)

type fakeTx struct{}

func (fakeTx) WithTx(ctx context.Context, fn func(context.Context) error) error { return fn(ctx) }

type fakeOutbox struct {
	events []auditdomain.OutboxEvent
	err    error
}

func (f *fakeOutbox) Enqueue(_ context.Context, event auditdomain.OutboxEvent) error {
	if f.err != nil {
		return f.err
	}
	f.events = append(f.events, event)
	return nil
}

type fakeTenants struct {
	byID        map[string]domain.Tenant
	createErr   error
	findIDErr   error
	findSlugErr error
	updateErr   error
	listErr     error
}

func (f *fakeTenants) Create(_ context.Context, tenant domain.Tenant) error {
	if f.createErr != nil {
		return f.createErr
	}
	f.byID[tenant.ID()] = tenant
	return nil
}

func (f *fakeTenants) FindByID(_ context.Context, id string) (domain.Tenant, error) {
	if f.findIDErr != nil {
		return domain.Tenant{}, f.findIDErr
	}
	tenant, ok := f.byID[id]
	if !ok {
		return domain.Tenant{}, domain.ErrNotFound
	}
	return tenant, nil
}

func (f *fakeTenants) FindBySlug(_ context.Context, slug string) (domain.Tenant, error) {
	if f.findSlugErr != nil {
		return domain.Tenant{}, f.findSlugErr
	}
	for _, tenant := range f.byID {
		if tenant.Slug() == slug {
			return tenant, nil
		}
	}
	return domain.Tenant{}, domain.ErrNotFound
}

func (f *fakeTenants) Update(_ context.Context, tenant domain.Tenant) error {
	if f.updateErr != nil {
		return f.updateErr
	}
	f.byID[tenant.ID()] = tenant
	return nil
}

func (f *fakeTenants) List(_ context.Context, status string, _, _ int) ([]domain.Tenant, int64, error) {
	if f.listErr != nil {
		return nil, 0, f.listErr
	}
	result := make([]domain.Tenant, 0, len(f.byID))
	for _, tenant := range f.byID {
		if status == "" || string(tenant.Status()) == status {
			result = append(result, tenant)
		}
	}
	return result, int64(len(result)), nil
}

type fakeMemberships struct {
	items         []domain.Membership
	createErr     error
	hasHomeErr    error
	findByUserErr error
	updateErr     error
	listErr       error
}

func (f *fakeMemberships) Create(_ context.Context, membership domain.Membership) error {
	if f.createErr != nil {
		return f.createErr
	}
	f.items = append(f.items, membership)
	return nil
}

func (f *fakeMemberships) HasActiveMembership(_ context.Context, userID string) (bool, error) {
	if f.hasHomeErr != nil {
		return false, f.hasHomeErr
	}
	for _, membership := range f.items {
		if membership.UserID == userID && membership.Status == domain.MembershipActive {
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeMemberships) FindByTenantUser(_ context.Context, tenantID, userID string) (domain.Membership, error) {
	if f.findByUserErr != nil {
		return domain.Membership{}, f.findByUserErr
	}
	for _, membership := range f.items {
		if membership.TenantID == tenantID && membership.UserID == userID {
			return membership, nil
		}
	}
	return domain.Membership{}, domain.ErrNotFound
}

func (f *fakeMemberships) Update(_ context.Context, membership domain.Membership) error {
	if f.updateErr != nil {
		return f.updateErr
	}
	for index, item := range f.items {
		if item.ID == membership.ID {
			f.items[index] = membership
			return nil
		}
	}
	return domain.ErrNotFound
}

func (f *fakeMemberships) List(_ context.Context, tenantID string, _, _ int) ([]domain.Membership, int64, error) {
	if f.listErr != nil {
		return nil, 0, f.listErr
	}
	result := make([]domain.Membership, 0, len(f.items))
	for _, item := range f.items {
		if item.TenantID == tenantID {
			result = append(result, item)
		}
	}
	return result, int64(len(result)), nil
}

type fakeInvitations struct {
	byID               map[string]domain.Invitation
	invitedRole        []string
	createErr          error
	findErr            error
	roleErr            error
	revokeErr          error
	listErr            error
	tokenFindErr       error
	tenantEmailFindErr error
	createRoleLinksErr error
	acceptErr          error
}

func (f *fakeInvitations) Create(_ context.Context, invitation domain.Invitation) error {
	if f.createErr != nil {
		return f.createErr
	}
	f.byID[invitation.ID] = invitation
	return nil
}

func (f *fakeInvitations) FindByID(_ context.Context, id string) (domain.Invitation, error) {
	if f.findErr != nil {
		return domain.Invitation{}, f.findErr
	}
	invitation, ok := f.byID[id]
	if !ok {
		return domain.Invitation{}, domain.ErrNotFound
	}
	return invitation, nil
}

func (f *fakeInvitations) RoleIDs(_ context.Context, _ string) ([]string, error) {
	if f.roleErr != nil {
		return nil, f.roleErr
	}
	return append([]string{}, f.invitedRole...), nil
}

func (f *fakeInvitations) Revoke(_ context.Context, tenantID, invitationID string, now time.Time) error {
	if f.revokeErr != nil {
		return f.revokeErr
	}
	invitation, ok := f.byID[invitationID]
	if !ok || invitation.TenantID != tenantID || invitation.Status != domain.InvitationPending {
		return domain.ErrConflict
	}
	invitation.Status = domain.InvitationRevoked
	invitation.RevokedAt = &now
	f.byID[invitationID] = invitation
	return nil
}

func (f *fakeInvitations) List(_ context.Context, tenantID, status string, _, _ int) ([]domain.Invitation, int64, error) {
	if f.listErr != nil {
		return nil, 0, f.listErr
	}
	result := make([]domain.Invitation, 0, len(f.byID))
	for _, invitation := range f.byID {
		if invitation.TenantID == tenantID && (status == "" || string(invitation.Status) == status) {
			result = append(result, invitation)
		}
	}
	return result, int64(len(result)), nil
}

func (f *fakeInvitations) FindPendingByTokenHash(_ context.Context, tokenHash string, now time.Time) (domain.Invitation, error) {
	if f.tokenFindErr != nil {
		return domain.Invitation{}, f.tokenFindErr
	}
	for _, invitation := range f.byID {
		if invitation.TokenHash == tokenHash && invitation.Status == domain.InvitationPending && invitation.ExpiresAt.After(now) {
			return invitation, nil
		}
	}
	return domain.Invitation{}, domain.ErrNotFound
}

func (f *fakeInvitations) FindPendingByTenantEmail(_ context.Context, tenantID, email string) (domain.Invitation, error) {
	if f.tenantEmailFindErr != nil {
		return domain.Invitation{}, f.tenantEmailFindErr
	}
	for _, invitation := range f.byID {
		if invitation.TenantID == tenantID && invitation.Email == email && invitation.Status == domain.InvitationPending {
			return invitation, nil
		}
	}
	return domain.Invitation{}, domain.ErrNotFound
}

func (f *fakeInvitations) CreateRoleLinks(_ context.Context, _ string, roleIDs []string) error {
	if f.createRoleLinksErr != nil {
		return f.createRoleLinksErr
	}
	f.invitedRole = append(f.invitedRole, roleIDs...)
	return nil
}

func (f *fakeInvitations) Accept(_ context.Context, invitationID, userID string, now time.Time) error {
	if f.acceptErr != nil {
		return f.acceptErr
	}
	invitation, ok := f.byID[invitationID]
	if !ok || invitation.Status != domain.InvitationPending {
		return domain.ErrNotFound
	}
	invitation.Status = domain.InvitationAccepted
	invitation.AcceptedByUserID = userID
	invitation.AcceptedAt = &now
	f.byID[invitationID] = invitation
	return nil
}

type fakeUsers struct {
	emails    map[string]bool
	existsErr error
	findErr   error
}

func (f *fakeUsers) ExistsByEmail(_ context.Context, email string) (bool, error) {
	if f.existsErr != nil {
		return false, f.existsErr
	}
	return f.emails[email], nil
}

func (f *fakeUsers) FindByID(_ context.Context, _ string) (domain.UserSummary, error) {
	if f.findErr != nil {
		return domain.UserSummary{}, f.findErr
	}
	return domain.UserSummary{}, domain.ErrNotFound
}

func (f *fakeUsers) FindByEmail(_ context.Context, _ string) (domain.UserSummary, error) {
	if f.findErr != nil {
		return domain.UserSummary{}, f.findErr
	}
	return domain.UserSummary{}, domain.ErrNotFound
}

type fakeThrottle struct {
	failures   map[string]int
	blocked    map[string]bool
	blockedErr error
	recordErr  error
	resetErr   error
}

func (f *fakeThrottle) Blocked(_ context.Context, key string, _ time.Time) (bool, error) {
	if f.blockedErr != nil {
		return false, f.blockedErr
	}
	return f.blocked[key], nil
}

func (f *fakeThrottle) RecordFailure(_ context.Context, key string, _ time.Time, _ time.Duration, maxAttempts int) (bool, error) {
	if f.recordErr != nil {
		return false, f.recordErr
	}
	f.failures[key]++
	if f.failures[key] >= maxAttempts {
		f.blocked[key] = true
		return true, nil
	}
	return false, nil
}

func (f *fakeThrottle) Reset(_ context.Context, key string) error {
	if f.resetErr != nil {
		return f.resetErr
	}
	delete(f.failures, key)
	delete(f.blocked, key)
	return nil
}

func TestInviteRateLimited(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	svc, err := New(Options{
		Tenants:     &fakeTenants{byID: map[string]domain.Tenant{}},
		Memberships: &fakeMemberships{},
		Invitations: &fakeInvitations{byID: map[string]domain.Invitation{}},
		Users:       &fakeUsers{emails: map[string]bool{}},
		Tx:          fakeTx{}, Outbox: &fakeOutbox{}, Throttle: &fakeThrottle{failures: map[string]int{}, blocked: map[string]bool{}},
		Clock: clock.Fixed{At: now}, AuthUIBaseURL: "https://iam.example.com/auth",
		InvitationMaxAttempts: 2, InvitationWindow: time.Minute,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	tenant, err := svc.CreateTenant(ctx, CreateTenantInput{Name: "Throttle", Slug: "throttle"})
	if err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	for _, email := range []string{"invite1@example.com", "invite2@example.com"} {
		if _, err := svc.Invite(ctx, InviteInput{TenantID: tenant.ID(), Email: email, InvitedByUserID: "admin-1"}); err != nil {
			t.Fatalf("Invite %s: %v", email, err)
		}
	}
	if _, err := svc.Invite(ctx, InviteInput{TenantID: tenant.ID(), Email: "invite3@example.com", InvitedByUserID: "admin-1"}); err == nil {
		t.Fatal("expected invitation rate limit")
	}
}

type fakeRoles struct {
	assignedTenant  string
	assignedUser    string
	provisionErr    error
	validateErr     error
	bindErr         error
	assignMemberErr error
	assignErr       error
	setErr          error
}

func (f *fakeRoles) ProvisionTenant(_ context.Context, _ string, _ time.Time) error {
	return f.provisionErr
}
func (f *fakeRoles) ValidateTenantRoles(_ context.Context, _ string, _ []string) error {
	return f.validateErr
}
func (f *fakeRoles) BindInvitationRoles(_ context.Context, _, _, _, _ string, _ time.Time) error {
	return f.bindErr
}
func (f *fakeRoles) AssignMemberRole(_ context.Context, tenantID, userID, _ string, _ time.Time) error {
	if f.assignMemberErr != nil {
		return f.assignMemberErr
	}
	f.assignedTenant = tenantID
	f.assignedUser = userID
	return nil
}
func (f *fakeRoles) AssignRoles(_ context.Context, _, _ string, _ []string, _ string) error {
	return f.assignErr
}
func (f *fakeRoles) SetMemberRoles(_ context.Context, _, _ string, _ []string, _ string, _ time.Time) error {
	return f.setErr
}

func TestJoinTenantAssignsMemberRole(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	memberships := &fakeMemberships{}
	roles := &fakeRoles{}
	svc, err := New(Options{
		Tenants: &fakeTenants{byID: map[string]domain.Tenant{}}, Memberships: memberships,
		Invitations: &fakeInvitations{byID: map[string]domain.Invitation{}},
		Users:       &fakeUsers{emails: map[string]bool{}}, Roles: roles,
		Tx: fakeTx{}, Outbox: &fakeOutbox{}, Clock: clock.Fixed{At: now},
		AuthUIBaseURL: "https://iam.example.com/auth",
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	tenant, err := svc.CreateTenant(ctx, CreateTenantInput{Name: "Join", Slug: "join"})
	if err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	if err := svc.JoinTenant(ctx, tenant.ID(), "user-1", now); err != nil {
		t.Fatalf("JoinTenant: %v", err)
	}
	if len(memberships.items) != 1 || !memberships.items[0].IsHome {
		t.Fatalf("unexpected memberships: %+v", memberships.items)
	}
	if roles.assignedTenant != tenant.ID() || roles.assignedUser != "user-1" {
		t.Fatalf("member role assignment = %+v", roles)
	}
}

func TestInviteAndAcceptCreatesMembership(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	invitations := &fakeInvitations{byID: map[string]domain.Invitation{}}
	memberships := &fakeMemberships{}
	outbox := &fakeOutbox{}
	emailCipher, err := crypto.NewEmailCipher("MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=")
	if err != nil {
		t.Fatalf("NewEmailCipher: %v", err)
	}
	svc, err := New(Options{
		Tenants:       &fakeTenants{byID: map[string]domain.Tenant{}},
		Memberships:   memberships,
		Invitations:   invitations,
		Users:         &fakeUsers{emails: map[string]bool{}},
		Tx:            fakeTx{},
		Outbox:        outbox,
		EmailCipher:   emailCipher,
		Clock:         clock.Fixed{At: now},
		AuthUIBaseURL: "https://iam.example.com/auth",
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	tenant, err := svc.CreateTenant(ctx, CreateTenantInput{Name: "Acme", Slug: "acme"})
	if err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	result, err := svc.Invite(ctx, InviteInput{TenantID: tenant.ID(), Email: "new@example.com", InvitedByUserID: "admin-1"})
	if err != nil {
		t.Fatalf("Invite: %v", err)
	}
	if result.Token == "" || result.InvitationID == "" {
		t.Fatalf("unexpected invite result: %+v", result)
	}
	var emailEvent *auditdomain.OutboxEvent
	tenantCreated := false
	for i := range outbox.events {
		switch outbox.events[i].EventType {
		case auditdomain.EventEmailSend:
			emailEvent = &outbox.events[i]
		case "tenant.created":
			tenantCreated = true
		}
	}
	if !tenantCreated || emailEvent == nil {
		t.Fatalf("unexpected outbox events: %+v", outbox.events)
	}
	var payload auditdomain.EmailSendPayload
	if err := json.Unmarshal(emailEvent.Payload, &payload); err != nil {
		t.Fatalf("email payload: %v", err)
	}
	if payload.Text != "" || payload.TextCiphertext == "" {
		t.Fatalf("expected encrypted invitation payload, got %+v", payload)
	}
	emailText, err := emailCipher.OpenString(payload.TextCiphertext)
	if err != nil || !strings.Contains(emailText, "token="+result.Token) {
		t.Fatalf("invitation link missing token: %q, %v", emailText, err)
	}

	invitation, err := svc.FindPendingByTokenHash(ctx, crypto.HashToken(result.Token), now)
	if err != nil {
		t.Fatalf("FindPendingByTokenHash: %v", err)
	}
	if err := svc.AcceptInvitation(ctx, invitation, "user-1", now); err != nil {
		t.Fatalf("AcceptInvitation: %v", err)
	}
	if len(memberships.items) != 1 {
		t.Fatalf("memberships = %d, want 1", len(memberships.items))
	}
	if membership := memberships.items[0]; !membership.IsHome || membership.TenantID != tenant.ID() || membership.UserID != "user-1" {
		t.Fatalf("unexpected membership: %+v", membership)
	}
	if invitations.byID[invitation.ID].Status != domain.InvitationAccepted {
		t.Fatalf("invitation status = %s", invitations.byID[invitation.ID].Status)
	}
}
