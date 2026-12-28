// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Identity auth failure-branch and admin coverage tests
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
	"github.com/darkerjoe/lioniam/platform/crypto"
	"github.com/darkerjoe/lioniam/platform/ids"
	tenancydomain "github.com/darkerjoe/lioniam/tenancy/domain"
)

type identityBranchFixture struct {
	svc           *AuthService
	users         *fakeUsers
	credentials   *fakeCredentials
	sessions      *fakeSessions
	tokens        *fakeTokens
	registrations *fakeRegistrations
	outbox        *fakeOutbox
	throttle      *fakeThrottle
	audit         *fakeAudit
}

func newIdentityBranchFixture(t *testing.T) *identityBranchFixture {
	t.Helper()
	svc, outbox, tokens, registrations, sessions, throttle := newTestService(t)
	audit := &fakeAudit{}
	svc.opts.Audit = audit
	return &identityBranchFixture{
		svc: svc, users: svc.opts.Users.(*fakeUsers), credentials: svc.opts.Credentials.(*fakeCredentials),
		sessions: sessions, tokens: tokens, registrations: registrations,
		outbox: outbox, throttle: throttle, audit: audit,
	}
}

func (f *identityBranchFixture) activeUser(t *testing.T, email, password string) domain.User {
	t.Helper()
	user, err := f.svc.BootstrapActiveUser(context.Background(), email, "Branch User", password)
	if err != nil {
		t.Fatalf("bootstrap active user: %v", err)
	}
	return user
}

func (f *identityBranchFixture) pendingUser(t *testing.T, email string) domain.User {
	t.Helper()
	user, err := domain.NewUser(domain.NewUserParams{
		ID: ids.MustNew(), Email: email, DisplayName: "Pending User", Status: domain.UserPending,
		CreatedAt: identityAdminNow, UpdatedAt: identityAdminNow,
	})
	if err != nil {
		t.Fatalf("new pending user: %v", err)
	}
	if err := f.users.Create(context.Background(), user); err != nil {
		t.Fatalf("create pending user: %v", err)
	}
	return user
}

func (f *identityBranchFixture) userWithStatus(t *testing.T, email string, status domain.UserStatus, password string) domain.User {
	t.Helper()
	user, err := domain.NewUser(domain.NewUserParams{
		ID: ids.MustNew(), Email: email, DisplayName: "Branch User", Status: status,
		CreatedAt: identityAdminNow, UpdatedAt: identityAdminNow,
	})
	if err != nil {
		t.Fatalf("new user: %v", err)
	}
	if err := f.users.Create(context.Background(), user); err != nil {
		t.Fatalf("create user: %v", err)
	}
	if password != "" {
		hash, err := crypto.HashPassword(password)
		if err != nil {
			t.Fatalf("hash password: %v", err)
		}
		if err := f.credentials.Upsert(context.Background(), domain.Credential{
			ID: ids.MustNew(), UserID: user.ID(), Type: "password", SecretHash: hash,
			Status: "active", CreatedAt: identityAdminNow, UpdatedAt: identityAdminNow,
		}); err != nil {
			t.Fatalf("create credential: %v", err)
		}
	}
	return user
}

func (f *identityBranchFixture) registration(email string, status domain.RegistrationStatus, tenantID string) string {
	requestID := ids.MustNew()
	f.registrations.byID[requestID] = domain.RegistrationRequest{
		ID: requestID, Email: email, DisplayName: "Branch Registration", RequestedTenantID: tenantID,
		Status: status, CreatedAt: identityAdminNow, UpdatedAt: identityAdminNow,
	}
	return requestID
}

func (f *identityBranchFixture) token(raw string, purpose domain.TokenPurpose, subjectType domain.TokenSubjectType, subjectID string, metadata []byte) {
	hash := crypto.HashToken(raw)
	f.tokens.byHash[hash] = domain.OneTimeToken{
		TokenHash: hash, Purpose: purpose, SubjectType: subjectType, SubjectID: subjectID,
		CreatedAt: identityAdminNow, ExpiresAt: identityAdminNow.Add(time.Hour), Metadata: metadata,
	}
}

func (f *identityBranchFixture) prepareVerify(t *testing.T, status domain.RegistrationStatus) string {
	t.Helper()
	requestID := ids.MustNew()
	raw := "verify-" + ids.MustNew()
	f.registrations.byID[requestID] = domain.RegistrationRequest{
		ID: requestID, Email: "verify@example.com", DisplayName: "Verify",
		Status: status, CreatedAt: identityAdminNow, UpdatedAt: identityAdminNow,
	}
	f.token(raw, domain.TokenEmailVerification, domain.SubjectRegistrationRequest, requestID, nil)
	return raw
}

func (f *identityBranchFixture) prepareReset(t *testing.T, user domain.User) string {
	t.Helper()
	raw := "reset-" + ids.MustNew()
	f.token(raw, domain.TokenPasswordReset, domain.SubjectUser, user.ID(), nil)
	return raw
}

type identityBranchMemberships struct {
	err   error
	calls int
}

func (m *identityBranchMemberships) JoinTenant(context.Context, string, string, time.Time) error {
	if m.err != nil {
		return m.err
	}
	m.calls++
	return nil
}

type identityBranchRoles struct {
	err   error
	calls int
}

func (r *identityBranchRoles) AssignRoles(context.Context, string, string, []string, string) error {
	if r.err != nil {
		return r.err
	}
	r.calls++
	return nil
}

type identityBranchRefresh struct {
	err   error
	calls int
}

func (r *identityBranchRefresh) RevokeByUserID(context.Context, string, string, time.Time) error {
	if r.err != nil {
		return r.err
	}
	r.calls++
	return nil
}

func TestIdentityBranchBootstrapRegisterVerify(t *testing.T) {
	ctx := context.Background()
	f := newIdentityBranchFixture(t)
	f.users.findEmailErr = errors.New("users unavailable")
	if _, err := f.svc.BootstrapActiveUser(ctx, "bootstrap-error@example.com", "Bootstrap", "valid password 123"); err == nil {
		t.Fatal("BootstrapActiveUser user lookup error must fail")
	}
	f.users.findEmailErr = nil
	f.users.createErr = errors.New("create failed")
	if _, err := f.svc.BootstrapActiveUser(ctx, "bootstrap-create@example.com", "Bootstrap", "valid password 123"); err == nil {
		t.Fatal("BootstrapActiveUser create error must fail")
	}
	f.users.createErr = nil
	f.credentials.upsertErr = errors.New("credential failed")
	if _, err := f.svc.BootstrapActiveUser(ctx, "bootstrap-credential@example.com", "Bootstrap", "valid password 123"); err == nil {
		t.Fatal("BootstrapActiveUser credential error must fail")
	}
	f.credentials.upsertErr = nil
	f.outbox.err = errors.New("outbox failed")
	if _, err := f.svc.BootstrapActiveUser(ctx, "bootstrap-outbox@example.com", "Bootstrap", "valid password 123"); err == nil {
		t.Fatal("BootstrapActiveUser outbox error must fail")
	}
	f.outbox.err = nil
	f.audit.err = errors.New("audit failed")
	if _, err := f.svc.BootstrapActiveUser(ctx, "bootstrap-audit@example.com", "Bootstrap", "valid password 123"); err == nil {
		t.Fatal("BootstrapActiveUser audit error must fail")
	}
	f.audit.err = nil

	if _, err := f.svc.Register(ctx, RegisterInput{Email: "invalid", DisplayName: "Name"}); err == nil {
		t.Fatal("invalid registration email must fail")
	}
	if _, err := f.svc.Register(ctx, RegisterInput{Email: "display@example.com", DisplayName: ""}); err == nil {
		t.Fatal("invalid display name must fail")
	}
	f.throttle.blockedErr = errors.New("throttle failed")
	if _, err := f.svc.Register(ctx, RegisterInput{Email: "throttle@example.com", DisplayName: "Throttle"}); err == nil {
		t.Fatal("registration throttle error must fail")
	}
	f.throttle.blockedErr = nil
	f.users.findEmailErr = errors.New("users unavailable")
	if _, err := f.svc.Register(ctx, RegisterInput{Email: "lookup@example.com", DisplayName: "Lookup"}); err == nil {
		t.Fatal("registration user lookup error must fail")
	}
	f.users.findEmailErr = nil
	f.registrations.latestErr = errors.New("registrations unavailable")
	if _, err := f.svc.Register(ctx, RegisterInput{Email: "latest@example.com", DisplayName: "Latest"}); err == nil {
		t.Fatal("registration latest lookup error must fail")
	}
	f.registrations.latestErr = nil
	f.activeUser(t, "exists@example.com", "valid password 123")
	f.throttle.recordErr = errors.New("record throttle failed")
	if _, err := f.svc.Register(ctx, RegisterInput{Email: "exists@example.com", DisplayName: "Exists"}); err == nil {
		t.Fatal("registration conflict throttle error must fail")
	}
	f.throttle.recordErr = nil
	f.registration("open@example.com", domain.RegistrationPendingEmailVerification, "")
	f.throttle.recordErr = errors.New("record throttle failed")
	if _, err := f.svc.Register(ctx, RegisterInput{Email: "open@example.com", DisplayName: "Open"}); err == nil {
		t.Fatal("open registration conflict throttle error must fail")
	}
	f.throttle.recordErr = nil
	f.registrations.createErr = errors.New("create failed")
	if _, err := f.svc.Register(ctx, RegisterInput{Email: "tx-create@example.com", DisplayName: "Create"}); err == nil {
		t.Fatal("registration create error must fail")
	}
	f.registrations.createErr = nil
	f.tokens.createErr = errors.New("token failed")
	if _, err := f.svc.Register(ctx, RegisterInput{Email: "tx-token@example.com", DisplayName: "Token"}); err == nil {
		t.Fatal("registration token error must fail")
	}
	f.tokens.createErr = nil
	f.outbox.err = errors.New("outbox failed")
	if _, err := f.svc.Register(ctx, RegisterInput{Email: "tx-outbox@example.com", DisplayName: "Outbox"}); err == nil {
		t.Fatal("registration outbox error must fail")
	}
	f.outbox.err = nil
	f.audit.err = errors.New("audit failed")
	if _, err := f.svc.Register(ctx, RegisterInput{Email: "tx-audit@example.com", DisplayName: "Audit"}); err == nil {
		t.Fatal("registration audit error must fail")
	}
	f.audit.err = nil

	if _, err := f.svc.VerifyEmail(ctx, "missing-verify-token"); err == nil {
		t.Fatal("missing verification token must fail")
	}
	f.tokens.consumeErr = errors.New("consume failed")
	if _, err := f.svc.VerifyEmail(ctx, "consume-error"); err == nil {
		t.Fatal("verification consume error must fail")
	}
	f.tokens.consumeErr = nil
	raw := f.prepareVerify(t, domain.RegistrationPendingEmailVerification)
	f.registrations.findErr = errors.New("registration missing")
	if _, err := f.svc.VerifyEmail(ctx, raw); err == nil {
		t.Fatal("verification registration lookup error must fail")
	}
	f.registrations.findErr = nil
	raw = f.prepareVerify(t, domain.RegistrationCompleted)
	if _, err := f.svc.VerifyEmail(ctx, raw); err == nil {
		t.Fatal("verification of processed registration must fail")
	}
	raw = f.prepareVerify(t, domain.RegistrationPendingEmailVerification)
	f.registrations.updateErr = errors.New("update failed")
	if _, err := f.svc.VerifyEmail(ctx, raw); err == nil {
		t.Fatal("verification update error must fail")
	}
	f.registrations.updateErr = nil
	raw = f.prepareVerify(t, domain.RegistrationPendingEmailVerification)
	f.audit.err = errors.New("audit failed")
	if _, err := f.svc.VerifyEmail(ctx, raw); err == nil {
		t.Fatal("verification audit error must fail")
	}
	f.audit.err = nil
}

func TestIdentityBranchApproveAndActivateFunctions(t *testing.T) {
	ctx := context.Background()
	f := newIdentityBranchFixture(t)
	if _, err := f.svc.ApproveRegistration(ctx, ApproveRegistrationInput{RequestID: "missing", ReviewerUserID: "reviewer"}); err == nil {
		t.Fatal("missing registration must fail")
	}
	completedID := f.registration("completed@example.com", domain.RegistrationCompleted, "")
	if _, err := f.svc.ApproveRegistration(ctx, ApproveRegistrationInput{RequestID: completedID, ReviewerUserID: "reviewer"}); err == nil {
		t.Fatal("completed registration must fail")
	}
	reviewer := f.activeUser(t, "self-review@example.com", "valid password 123")
	selfID := f.registration("self-review@example.com", domain.RegistrationPendingReview, "")
	f.audit.err = errors.New("audit failed")
	if _, err := f.svc.ApproveRegistration(ctx, ApproveRegistrationInput{RequestID: selfID, ReviewerUserID: reviewer.ID()}); err == nil {
		t.Fatal("self-review audit error must fail")
	}
	f.audit.err = nil
	reviewerID := f.activeUser(t, "reviewer@example.com", "valid password 123")
	reviewID := f.registration("review-target@example.com", domain.RegistrationPendingReview, "")
	f.users.findIDErr = errors.New("reviewer lookup failed")
	if _, err := f.svc.ApproveRegistration(ctx, ApproveRegistrationInput{RequestID: reviewID, ReviewerUserID: reviewerID.ID()}); err == nil {
		t.Fatal("reviewer lookup error must fail")
	}
	f.users.findIDErr = nil
	newID := f.registration("new-user@example.com", domain.RegistrationPendingReview, "")
	f.users.findEmailErr = errors.New("user lookup failed")
	if _, err := f.svc.ApproveRegistration(ctx, ApproveRegistrationInput{RequestID: newID}); err == nil {
		t.Fatal("approval user lookup error must fail")
	}
	f.users.findEmailErr = nil
	newID = f.registration("create-user@example.com", domain.RegistrationPendingReview, "")
	f.users.createErr = errors.New("create failed")
	if _, err := f.svc.ApproveRegistration(ctx, ApproveRegistrationInput{RequestID: newID}); err == nil {
		t.Fatal("approval user creation error must fail")
	}
	f.users.createErr = nil
	f.activeUser(t, "already-active@example.com", "valid password 123")
	activeID := f.registration("already-active@example.com", domain.RegistrationPendingReview, "")
	if _, err := f.svc.ApproveRegistration(ctx, ApproveRegistrationInput{RequestID: activeID}); err == nil {
		t.Fatal("approval of active email must fail")
	}
	tenantID := ids.MustNew()
	tenantIDForReg := f.registration("tenant-missing@example.com", domain.RegistrationPendingReview, tenantID)
	if _, err := f.svc.ApproveRegistration(ctx, ApproveRegistrationInput{RequestID: tenantIDForReg}); err == nil {
		t.Fatal("approval without membership service must fail")
	}
	memberships := &identityBranchMemberships{err: errors.New("join failed")}
	f.svc.opts.Memberships = memberships
	joinID := f.registration("join-error@example.com", domain.RegistrationPendingReview, tenantID)
	if _, err := f.svc.ApproveRegistration(ctx, ApproveRegistrationInput{RequestID: joinID}); err == nil {
		t.Fatal("membership failure must fail approval")
	}
	memberships.err = nil
	roleID := ids.MustNew()
	roleMissingID := f.registration("roles-missing@example.com", domain.RegistrationPendingReview, tenantID)
	if _, err := f.svc.ApproveRegistration(ctx, ApproveRegistrationInput{RequestID: roleMissingID, RoleIDs: []string{roleID}}); err == nil {
		t.Fatal("approval without role service must fail")
	}
	roles := &identityBranchRoles{err: errors.New("assign failed")}
	f.svc.opts.Roles = roles
	roleErrorID := f.registration("roles-error@example.com", domain.RegistrationPendingReview, tenantID)
	if _, err := f.svc.ApproveRegistration(ctx, ApproveRegistrationInput{RequestID: roleErrorID, RoleIDs: []string{roleID}}); err == nil {
		t.Fatal("role assignment error must fail approval")
	}
	roles.err = nil
	noTenantID := f.registration("role-no-tenant@example.com", domain.RegistrationPendingReview, "")
	if _, err := f.svc.ApproveRegistration(ctx, ApproveRegistrationInput{RequestID: noTenantID, RoleIDs: []string{roleID}}); err == nil {
		t.Fatal("roles without tenant must fail")
	}
	tokenErrorID := f.registration("approval-token@example.com", domain.RegistrationPendingReview, "")
	f.tokens.createErr = errors.New("token failed")
	if _, err := f.svc.ApproveRegistration(ctx, ApproveRegistrationInput{RequestID: tokenErrorID}); err == nil {
		t.Fatal("approval token error must fail")
	}
	f.tokens.createErr = nil
	updateErrorID := f.registration("approval-update@example.com", domain.RegistrationPendingReview, "")
	f.registrations.updateErr = errors.New("update failed")
	if _, err := f.svc.ApproveRegistration(ctx, ApproveRegistrationInput{RequestID: updateErrorID}); err == nil {
		t.Fatal("approval update error must fail")
	}
	f.registrations.updateErr = nil
	outboxID := f.registration("approval-outbox@example.com", domain.RegistrationPendingReview, "")
	f.outbox.err = errors.New("outbox failed")
	if _, err := f.svc.ApproveRegistration(ctx, ApproveRegistrationInput{RequestID: outboxID}); err == nil {
		t.Fatal("approval outbox error must fail")
	}
	f.outbox.err = nil
	auditID := f.registration("approval-audit@example.com", domain.RegistrationPendingReview, "")
	f.audit.err = errors.New("audit failed")
	if _, err := f.svc.ApproveRegistration(ctx, ApproveRegistrationInput{RequestID: auditID}); err == nil {
		t.Fatal("approval audit error must fail")
	}
	f.audit.err = nil
	successID := f.registration("approval-success@example.com", domain.RegistrationPendingReview, tenantID)
	membershipsBefore, rolesBefore := memberships.calls, roles.calls
	result, err := f.svc.ApproveRegistration(ctx, ApproveRegistrationInput{RequestID: successID, RoleIDs: []string{roleID}})
	if err != nil || result.RequestID != successID || result.UserID == "" ||
		memberships.calls != membershipsBefore+1 || roles.calls != rolesBefore+1 {
		t.Fatalf("approval success = %+v, %v memberships=%+v roles=%+v", result, err, memberships, roles)
	}

	if err := f.svc.Activate(ctx, "token", "short"); err == nil {
		t.Fatal("invalid activation password must fail")
	}
	if err := f.svc.Activate(ctx, "missing-activation", "valid password 123"); err == nil {
		t.Fatal("missing activation token must fail")
	}
	f.tokens.consumeErr = errors.New("consume failed")
	if err := f.svc.Activate(ctx, "consume-error", "valid password 123"); err == nil {
		t.Fatal("activation token consume error must fail")
	}
	f.tokens.consumeErr = nil
	invitations := &fakeInvitationService{findErr: errors.New("invitation lookup failed")}
	f.svc.opts.Invitations = invitations
	if err := f.svc.Activate(ctx, "invitation-token", "valid password 123"); err == nil {
		t.Fatal("invitation lookup error must fail")
	}
	invitations.findErr = nil
	invitations.invitation = tenancyInvitationForTest("conflict@example.com")
	f.activeUser(t, "conflict@example.com", "valid password 123")
	if err := f.svc.Activate(ctx, "invitation-token", "valid password 123"); err == nil {
		t.Fatal("invitation email conflict must fail")
	}
	invitations.invitation = tenancyInvitationForTest("invite-create@example.com")
	f.users.createErr = errors.New("create failed")
	if err := f.svc.Activate(ctx, "invitation-token", "valid password 123"); err == nil {
		t.Fatal("invitation user creation error must fail")
	}
	f.users.createErr = nil
	invitations.invitation = tenancyInvitationForTest("invite-outbox@example.com")
	f.outbox.err = errors.New("outbox failed")
	if err := f.svc.Activate(ctx, "invitation-token", "valid password 123"); err == nil {
		t.Fatal("invitation outbox error must fail")
	}
	f.outbox.err = nil
	invitations.invitation = tenancyInvitationForTest("invite-credential@example.com")
	f.credentials.upsertErr = errors.New("credential failed")
	if err := f.svc.Activate(ctx, "invitation-token", "valid password 123"); err == nil {
		t.Fatal("invitation credential error must fail")
	}
	f.credentials.upsertErr = nil
	invitations.invitation = tenancyInvitationForTest("invite-accept@example.com")
	invitations.acceptErr = errors.New("accept failed")
	if err := f.svc.Activate(ctx, "invitation-token", "valid password 123"); err == nil {
		t.Fatal("invitation accept error must fail")
	}
	invitations.acceptErr = nil
	invitations.invitation = tenancyInvitationForTest("invite-audit@example.com")
	f.audit.err = errors.New("audit failed")
	if err := f.svc.Activate(ctx, "invitation-token", "valid password 123"); err == nil {
		t.Fatal("invitation audit error must fail")
	}
	f.audit.err = nil
	f.svc.opts.Invitations = nil

	missingUser := f.pendingUser(t, "missing-user@example.com")
	f.token("activation-missing-user", domain.TokenRegistrationActivation, domain.SubjectUser, ids.MustNew(), nil)
	if err := f.svc.Activate(ctx, "activation-missing-user", "valid password 123"); err == nil {
		t.Fatal("activation missing user must fail")
	}
	_ = missingUser
	activeUser := f.activeUser(t, "activation-active@example.com", "valid password 123")
	f.token("activation-active", domain.TokenRegistrationActivation, domain.SubjectUser, activeUser.ID(), nil)
	if err := f.svc.Activate(ctx, "activation-active", "valid password 123"); err == nil {
		t.Fatal("activation of active user must fail")
	}
	pending := f.pendingUser(t, "activation-pending@example.com")
	f.token("activation-credential", domain.TokenRegistrationActivation, domain.SubjectUser, pending.ID(), nil)
	f.credentials.upsertErr = errors.New("credential failed")
	if err := f.svc.Activate(ctx, "activation-credential", "valid password 123"); err == nil {
		t.Fatal("activation credential error must fail")
	}
	f.credentials.upsertErr = nil
	f.token("activation-update", domain.TokenRegistrationActivation, domain.SubjectUser, pending.ID(), nil)
	f.users.updateErr = errors.New("update failed")
	if err := f.svc.Activate(ctx, "activation-update", "valid password 123"); err == nil {
		t.Fatal("activation user update error must fail")
	}
	f.users.updateErr = nil
	f.token("activation-outbox", domain.TokenRegistrationActivation, domain.SubjectUser, pending.ID(), nil)
	f.outbox.err = errors.New("outbox failed")
	if err := f.svc.Activate(ctx, "activation-outbox", "valid password 123"); err == nil {
		t.Fatal("activation outbox error must fail")
	}
	f.outbox.err = nil
	pendingWithTenant := f.pendingUser(t, "activation-registration@example.com")
	tenantRequestID := f.registration("activation-registration@example.com", domain.RegistrationApprovedPendingActivation, tenantID)
	metadata := []byte(`{"registration_request_id":"` + tenantRequestID + `"}`)
	f.token("activation-metadata", domain.TokenRegistrationActivation, domain.SubjectUser, pendingWithTenant.ID(), metadata)
	f.svc.opts.Memberships = memberships
	beforeMemberships := memberships.calls
	if err := f.svc.Activate(ctx, "activation-metadata", "valid password 123"); err != nil {
		t.Fatalf("activation with registration metadata: %v", err)
	}
	if memberships.calls != beforeMemberships+1 || f.registrations.byID[tenantRequestID].Status != domain.RegistrationCompleted {
		t.Fatalf("activation metadata effects missing: memberships=%d request=%+v", memberships.calls, f.registrations.byID[tenantRequestID])
	}
	f.svc.opts.Memberships = nil
	pendingAudit := f.pendingUser(t, "activation-audit@example.com")
	f.token("activation-audit", domain.TokenRegistrationActivation, domain.SubjectUser, pendingAudit.ID(), nil)
	f.audit.err = errors.New("audit failed")
	if err := f.svc.Activate(ctx, "activation-audit", "valid password 123"); err == nil {
		t.Fatal("activation audit error must fail")
	}
	f.audit.err = nil
}

func auditEventWithInvalidIP() auditdomain.AuditEvent {
	return auditdomain.AuditEvent{ActorType: "anonymous", Action: "test", ActorIP: "not-an-ip"}
}

func tenancyInvitationForTest(email string) tenancydomain.Invitation {
	return tenancydomain.Invitation{
		ID: ids.MustNew(), TenantID: ids.MustNew(), Email: email,
		Status: tenancydomain.InvitationPending, ExpiresAt: identityAdminNow.Add(time.Hour),
	}
}

func (f *identityBranchFixture) session(raw, userID string) {
	hash := crypto.HashToken(raw)
	session := domain.Session{
		ID: ids.MustNew(), TokenHash: hash, UserID: userID,
		AuthenticatedAt: identityAdminNow, CreatedAt: identityAdminNow, LastSeenAt: identityAdminNow,
		IdleExpiresAt: identityAdminNow.Add(time.Hour), AbsoluteExpiresAt: identityAdminNow.Add(12 * time.Hour),
		IP: "127.0.0.1", UserAgent: "branch-test",
	}
	f.sessions.byHash[hash] = session
	f.sessions.byID[session.ID] = session
}

func TestIdentityBranchLoginSessionAndReset(t *testing.T) {
	ctx := context.Background()
	const validPassword = "valid password 123"
	t.Run("login failure branches", func(t *testing.T) {
		f := newIdentityBranchFixture(t)
		if _, err := f.svc.Login(ctx, LoginInput{Identifier: "bad"}); err == nil {
			t.Fatal("invalid login identifier must fail")
		}
		f.throttle.blockedErr = errors.New("throttle failed")
		if _, err := f.svc.Login(ctx, LoginInput{Identifier: "throttle@example.com", Password: validPassword}); err == nil {
			t.Fatal("login throttle error must fail")
		}
		f.throttle.blockedErr = nil
		f.users.findEmailErr = errors.New("users unavailable")
		if _, err := f.svc.Login(ctx, LoginInput{Identifier: "lookup@example.com", Password: validPassword}); err == nil {
			t.Fatal("login user lookup error must fail")
		}
		f.users.findEmailErr = nil
		f.activeUser(t, "credential@example.com", validPassword)
		f.credentials.findErr = errors.New("credentials unavailable")
		if _, err := f.svc.Login(ctx, LoginInput{Identifier: "credential@example.com", Password: validPassword}); err == nil {
			t.Fatal("login credential error must fail")
		}
		f.credentials.findErr = nil
		f.throttle.recordErr = errors.New("record throttle failed")
		if _, err := f.svc.Login(ctx, LoginInput{Identifier: "credential@example.com", Password: "wrong password 123"}); err == nil {
			t.Fatal("login failure throttle error must fail")
		}
		f.throttle.recordErr = nil
		f.audit.err = errors.New("audit failed")
		if _, err := f.svc.Login(ctx, LoginInput{Identifier: "credential@example.com", Password: "wrong password 123"}); err == nil {
			t.Fatal("login failure audit error must fail")
		}
		f.audit.err = nil
		f.userWithStatus(t, "disabled@example.com", domain.UserDisabled, validPassword)
		if _, err := f.svc.Login(ctx, LoginInput{Identifier: "disabled@example.com", Password: validPassword}); err == nil {
			t.Fatal("disabled user login must fail")
		}
		f.activeUser(t, "session-create@example.com", validPassword)
		f.sessions.createErr = errors.New("session create failed")
		if _, err := f.svc.Login(ctx, LoginInput{Identifier: "session-create@example.com", Password: validPassword}); err == nil {
			t.Fatal("login session create error must fail")
		}
		f.sessions.createErr = nil
		f.activeUser(t, "last-login@example.com", validPassword)
		f.users.updateLastLoginErr = errors.New("last login failed")
		if _, err := f.svc.Login(ctx, LoginInput{Identifier: "last-login@example.com", Password: validPassword}); err == nil {
			t.Fatal("login last-login error must fail")
		}
		f.users.updateLastLoginErr = nil
		f.activeUser(t, "login-audit@example.com", validPassword)
		f.audit.err = errors.New("audit failed")
		if _, err := f.svc.Login(ctx, LoginInput{Identifier: "login-audit@example.com", Password: validPassword}); err == nil {
			t.Fatal("login audit error must fail")
		}
		f.audit.err = nil
		f.activeUser(t, "long-login@example.com", validPassword)
		login, err := f.svc.Login(ctx, LoginInput{
			Identifier: "long-login@example.com", Password: validPassword,
			IP: strings.Repeat("1", 100), UserAgent: strings.Repeat("u", 700),
		})
		if err != nil || login.SessionToken == "" {
			t.Fatalf("long login = %+v, %v", login, err)
		}
	})

	t.Run("current session and logout branches", func(t *testing.T) {
		f := newIdentityBranchFixture(t)
		if _, err := f.svc.CurrentSession(ctx, ""); err == nil {
			t.Fatal("empty session token must fail")
		}
		if err := f.svc.Logout(ctx, ""); err != nil {
			t.Fatalf("empty logout: %v", err)
		}
		f.sessions.findErr = errors.New("sessions unavailable")
		if _, err := f.svc.CurrentSession(ctx, "any"); err == nil {
			t.Fatal("session lookup error must fail")
		}
		if err := f.svc.Logout(ctx, "any"); err == nil {
			t.Fatal("logout session lookup error must fail")
		}
		f.sessions.findErr = nil
		if _, err := f.svc.CurrentSession(ctx, "missing"); err == nil {
			t.Fatal("missing session must fail")
		}
		if err := f.svc.Logout(ctx, "missing"); err != nil {
			t.Fatalf("missing logout must succeed: %v", err)
		}
		user := f.activeUser(t, "session@example.com", validPassword)
		f.session("session-token", user.ID())
		f.users.findIDErr = errors.New("user lookup failed")
		if _, err := f.svc.CurrentSession(ctx, "session-token"); err == nil {
			t.Fatal("session user lookup error must fail")
		}
		f.users.findIDErr = nil
		f.session("missing-user-session", ids.MustNew())
		if _, err := f.svc.CurrentSession(ctx, "missing-user-session"); err == nil {
			t.Fatal("session for missing user must fail")
		}
		disabled := f.userWithStatus(t, "session-disabled@example.com", domain.UserDisabled, "")
		f.session("disabled-session", disabled.ID())
		if _, err := f.svc.CurrentSession(ctx, "disabled-session"); err == nil {
			t.Fatal("session for disabled user must fail")
		}
		f.session("touch-error", user.ID())
		f.sessions.touchErr = errors.New("touch failed")
		if _, err := f.svc.CurrentSession(ctx, "touch-error"); err == nil {
			t.Fatal("session touch error must fail")
		}
		f.sessions.touchErr = nil
		f.sessions.revokeErr = errors.New("revoke failed")
		if err := f.svc.Logout(ctx, "session-token"); err == nil {
			t.Fatal("session revoke error must fail")
		}
		f.sessions.revokeErr = nil
		f.audit.err = errors.New("audit failed")
		if err := f.svc.Logout(ctx, "session-token"); err == nil {
			t.Fatal("logout audit error must fail")
		}
		f.audit.err = nil
	})

	t.Run("password reset branches", func(t *testing.T) {
		f := newIdentityBranchFixture(t)
		if err := f.svc.ResetPassword(ctx, "token", "short"); err == nil {
			t.Fatal("invalid reset password must fail")
		}
		if err := f.svc.ResetPassword(ctx, "missing-reset", validPassword); err == nil {
			t.Fatal("missing reset token must fail")
		}
		f.tokens.consumeErr = errors.New("consume failed")
		if err := f.svc.ResetPassword(ctx, "consume-error", validPassword); err == nil {
			t.Fatal("reset consume error must fail")
		}
		f.tokens.consumeErr = nil
		user := f.activeUser(t, "reset@example.com", validPassword)
		raw := f.prepareReset(t, user)
		f.users.findIDErr = errors.New("user lookup failed")
		if err := f.svc.ResetPassword(ctx, raw, validPassword); err == nil {
			t.Fatal("reset user lookup error must fail")
		}
		f.users.findIDErr = nil
		f.token("reset-missing-user", domain.TokenPasswordReset, domain.SubjectUser, ids.MustNew(), nil)
		if err := f.svc.ResetPassword(ctx, "reset-missing-user", validPassword); err == nil {
			t.Fatal("reset for missing user must fail")
		}
		raw = f.prepareReset(t, user)
		f.credentials.upsertErr = errors.New("credential failed")
		if err := f.svc.ResetPassword(ctx, raw, validPassword); err == nil {
			t.Fatal("reset credential error must fail")
		}
		f.credentials.upsertErr = nil
		raw = f.prepareReset(t, user)
		f.users.updateErr = errors.New("update failed")
		if err := f.svc.ResetPassword(ctx, raw, validPassword); err == nil {
			t.Fatal("reset user update error must fail")
		}
		f.users.updateErr = nil
		raw = f.prepareReset(t, user)
		f.sessions.revokeByUserErr = errors.New("revoke failed")
		if err := f.svc.ResetPassword(ctx, raw, validPassword); err == nil {
			t.Fatal("reset session revoke error must fail")
		}
		f.sessions.revokeByUserErr = nil
		raw = f.prepareReset(t, user)
		f.audit.err = errors.New("audit failed")
		if err := f.svc.ResetPassword(ctx, raw, validPassword); err == nil {
			t.Fatal("reset audit error must fail")
		}
		f.audit.err = nil
		if err := f.svc.RequestPasswordReset(ctx, "bad-email", ""); err != nil {
			t.Fatalf("invalid reset email must be ignored: %v", err)
		}
		f.throttle.blockedErr = errors.New("throttle failed")
		if err := f.svc.RequestPasswordReset(ctx, "reset@example.com", ""); err == nil {
			t.Fatal("reset throttle error must fail")
		}
		f.throttle.blockedErr = nil
		f.throttle.recordErr = errors.New("record throttle failed")
		if err := f.svc.RequestPasswordReset(ctx, "missing-reset-user@example.com", ""); err == nil {
			t.Fatal("reset unknown user throttle error must fail")
		}
		f.throttle.recordErr = nil
		f.activeUser(t, "request-reset@example.com", validPassword)
		f.tokens.invalidateErr = errors.New("invalidate failed")
		if err := f.svc.RequestPasswordReset(ctx, "request-reset@example.com", ""); err == nil {
			t.Fatal("reset invalidate error must fail")
		}
		f.tokens.invalidateErr = nil
		f.tokens.createErr = errors.New("token failed")
		if err := f.svc.RequestPasswordReset(ctx, "request-reset@example.com", ""); err == nil {
			t.Fatal("reset token create error must fail")
		}
		f.tokens.createErr = nil
		f.outbox.err = errors.New("outbox failed")
		if err := f.svc.RequestPasswordReset(ctx, "request-reset@example.com", ""); err == nil {
			t.Fatal("reset outbox error must fail")
		}
		f.outbox.err = nil
		f.audit.err = errors.New("audit failed")
		if err := f.svc.RequestPasswordReset(ctx, "request-reset@example.com", ""); err == nil {
			t.Fatal("reset audit error must fail")
		}
		f.audit.err = nil
	})
}

func TestIdentityBranchAdminAndHelperPaths(t *testing.T) {
	ctx := context.Background()
	const validPassword = "valid password 123"
	f := newIdentityBranchFixture(t)
	if displayNameFromEmail("") != "User" || len([]rune(displayNameFromEmail(strings.Repeat("a", 150)+"@example.com"))) != 100 {
		t.Fatal("displayNameFromEmail branches failed")
	}
	if truncate("short", 10) != "short" || truncate("abcdef", 4) != "abcd" {
		t.Fatal("truncate branches failed")
	}
	if _, err := normalizeEmail("User@Example.com"); err != nil {
		t.Fatalf("normalizeEmail valid: %v", err)
	}
	for _, email := range []string{"", "a\r\nb", "not-an-email"} {
		if _, err := normalizeEmail(email); err == nil {
			t.Fatalf("normalizeEmail(%q) must fail", email)
		}
	}
	f.outbox.err = errors.New("outbox failed")
	if err := f.svc.enqueueEmail(ctx, "to@example.com", "subject", "text", "aggregate"); err == nil {
		t.Fatal("enqueueEmail error must fail")
	}
	f.outbox.err = nil
	f.audit.err = errors.New("audit failed")
	if err := f.svc.recordAudit(ctx, auditEventWithInvalidIP()); err == nil {
		t.Fatal("recordAudit error must fail")
	}
	f.audit.err = nil
	f.audit.events = nil
	if err := f.svc.recordAudit(ctx, auditEventWithInvalidIP()); err != nil || len(f.audit.events) != 1 || f.audit.events[0].ActorIP != "" {
		t.Fatalf("recordAudit invalid IP = %+v, %v", f.audit.events, err)
	}
	svcNoAudit := *f.svc
	svcNoAudit.opts.Audit = nil
	if err := svcNoAudit.recordAudit(ctx, auditEventWithInvalidIP()); err != nil {
		t.Fatalf("recordAudit without audit: %v", err)
	}
	f.throttle.blockedErr = errors.New("throttle failed")
	if err := f.svc.checkThrottle(ctx, []string{"key"}, identityAdminNow); err == nil {
		t.Fatal("checkThrottle error must fail")
	}
	f.throttle.blockedErr = nil
	f.throttle.blocked["key"] = true
	if err := f.svc.checkThrottle(ctx, []string{"key"}, identityAdminNow); err == nil {
		t.Fatal("blocked throttle must fail")
	}
	f.throttle.blocked["key"] = false
	f.throttle.recordErr = errors.New("record failed")
	if err := f.svc.recordThrottle(ctx, []string{"key"}, identityAdminNow, time.Minute, 5); err == nil {
		t.Fatal("recordThrottle error must fail")
	}
	f.throttle.recordErr = nil

	if err := f.svc.DisableUser(ctx, ids.MustNew(), "actor"); err == nil {
		t.Fatal("disable missing user must fail")
	}
	disabledPendingDeletion := f.userWithStatus(t, "disable-pending-deletion@example.com", domain.UserPendingDeletion, "")
	if err := f.svc.DisableUser(ctx, disabledPendingDeletion.ID(), "actor"); err == nil {
		t.Fatal("disable pending deletion user must fail")
	}
	disabledUser := f.userWithStatus(t, "disable-already@example.com", domain.UserDisabled, "")
	if err := f.svc.DisableUser(ctx, disabledUser.ID(), "actor"); err != nil {
		t.Fatalf("disable already disabled user: %v", err)
	}
	user := f.activeUser(t, "disable-update@example.com", validPassword)
	f.users.updateErr = errors.New("update failed")
	if err := f.svc.DisableUser(ctx, user.ID(), "actor"); err == nil {
		t.Fatal("disable update error must fail")
	}
	f.users.updateErr = nil
	user = f.activeUser(t, "disable-outbox@example.com", validPassword)
	f.outbox.err = errors.New("outbox failed")
	if err := f.svc.DisableUser(ctx, user.ID(), "actor"); err == nil {
		t.Fatal("disable outbox error must fail")
	}
	f.outbox.err = nil
	user = f.activeUser(t, "disable-session@example.com", validPassword)
	f.sessions.revokeByUserErr = errors.New("revoke failed")
	if err := f.svc.DisableUser(ctx, user.ID(), "actor"); err == nil {
		t.Fatal("disable session revoke error must fail")
	}
	f.sessions.revokeByUserErr = nil
	user = f.activeUser(t, "disable-refresh@example.com", validPassword)
	f.svc.opts.RefreshTokens = &identityBranchRefresh{err: errors.New("refresh failed")}
	if err := f.svc.DisableUser(ctx, user.ID(), "actor"); err == nil {
		t.Fatal("disable refresh revoke error must fail")
	}
	f.svc.opts.RefreshTokens = nil
	user = f.activeUser(t, "disable-audit@example.com", validPassword)
	f.audit.err = errors.New("audit failed")
	if err := f.svc.DisableUser(ctx, user.ID(), "actor"); err == nil {
		t.Fatal("disable audit error must fail")
	}
	f.audit.err = nil

	if err := f.svc.EnableUser(ctx, ids.MustNew(), "actor"); err == nil {
		t.Fatal("enable missing user must fail")
	}
	enablePendingDeletion := f.userWithStatus(t, "enable-pending-deletion@example.com", domain.UserPendingDeletion, "")
	if err := f.svc.EnableUser(ctx, enablePendingDeletion.ID(), "actor"); err == nil {
		t.Fatal("enable pending deletion user must fail")
	}
	activeUser := f.activeUser(t, "enable-active@example.com", validPassword)
	if err := f.svc.EnableUser(ctx, activeUser.ID(), "actor"); err != nil {
		t.Fatalf("enable active user: %v", err)
	}
	pendingUser := f.pendingUser(t, "enable-pending@example.com")
	if err := f.svc.EnableUser(ctx, pendingUser.ID(), "actor"); err == nil {
		t.Fatal("enable pending user must fail")
	}
	disabledForUpdate := f.userWithStatus(t, "enable-update@example.com", domain.UserDisabled, "")
	f.users.updateErr = errors.New("update failed")
	if err := f.svc.EnableUser(ctx, disabledForUpdate.ID(), "actor"); err == nil {
		t.Fatal("enable update error must fail")
	}
	f.users.updateErr = nil
	disabledForOutbox := f.userWithStatus(t, "enable-outbox@example.com", domain.UserDisabled, "")
	f.outbox.err = errors.New("outbox failed")
	if err := f.svc.EnableUser(ctx, disabledForOutbox.ID(), "actor"); err == nil {
		t.Fatal("enable outbox error must fail")
	}
	f.outbox.err = nil
	disabledForAudit := f.userWithStatus(t, "enable-audit@example.com", domain.UserDisabled, "")
	f.audit.err = errors.New("audit failed")
	if err := f.svc.EnableUser(ctx, disabledForAudit.ID(), "actor"); err == nil {
		t.Fatal("enable audit error must fail")
	}
	f.audit.err = nil

	if err := f.svc.RequestUserDeletion(ctx, ids.MustNew(), "actor"); err == nil {
		t.Fatal("deletion request for missing user must fail")
	}
	deletionPending := f.userWithStatus(t, "deletion-pending@example.com", domain.UserPendingDeletion, "")
	if err := f.svc.RequestUserDeletion(ctx, deletionPending.ID(), "actor"); err != nil {
		t.Fatalf("deletion request for pending deletion: %v", err)
	}
	deletionUpdate := f.activeUser(t, "deletion-update@example.com", validPassword)
	f.users.updateErr = errors.New("update failed")
	if err := f.svc.RequestUserDeletion(ctx, deletionUpdate.ID(), "actor"); err == nil {
		t.Fatal("deletion update error must fail")
	}
	f.users.updateErr = nil
	deletionOutbox := f.activeUser(t, "deletion-outbox@example.com", validPassword)
	f.outbox.err = errors.New("outbox failed")
	if err := f.svc.RequestUserDeletion(ctx, deletionOutbox.ID(), "actor"); err == nil {
		t.Fatal("deletion outbox error must fail")
	}
	f.outbox.err = nil
	deletionSession := f.activeUser(t, "deletion-session@example.com", validPassword)
	f.sessions.revokeByUserErr = errors.New("revoke failed")
	if err := f.svc.RequestUserDeletion(ctx, deletionSession.ID(), "actor"); err == nil {
		t.Fatal("deletion session revoke error must fail")
	}
	f.sessions.revokeByUserErr = nil
	deletionRefresh := f.activeUser(t, "deletion-refresh@example.com", validPassword)
	f.svc.opts.RefreshTokens = &identityBranchRefresh{err: errors.New("refresh failed")}
	if err := f.svc.RequestUserDeletion(ctx, deletionRefresh.ID(), "actor"); err == nil {
		t.Fatal("deletion refresh revoke error must fail")
	}
	f.svc.opts.RefreshTokens = nil
	deletionAudit := f.activeUser(t, "deletion-audit@example.com", validPassword)
	f.audit.err = errors.New("audit failed")
	if err := f.svc.RequestUserDeletion(ctx, deletionAudit.ID(), "actor"); err == nil {
		t.Fatal("deletion audit error must fail")
	}
	f.audit.err = nil

	if _, _, err := f.svc.ListUsers(ctx, "", "invalid", 0, 0); err == nil {
		t.Fatal("invalid user status must fail")
	}
	f.users.listErr = errors.New("list failed")
	if _, _, err := f.svc.ListUsers(ctx, "", "", 0, 0); err == nil {
		t.Fatal("user list error must fail")
	}
	f.users.listErr = nil
	if _, _, err := f.svc.ListRegistrationRequests(ctx, "invalid", "", 0, 0); err == nil {
		t.Fatal("invalid registration status must fail")
	}
	if _, _, err := f.svc.ListRegistrationRequests(ctx, "", "not-a-uuid", 0, 0); err == nil {
		t.Fatal("invalid registration tenant id must fail")
	}
	f.registrations.listErr = errors.New("list failed")
	if _, _, err := f.svc.ListRegistrationRequests(ctx, "", "", 0, 0); err == nil {
		t.Fatal("registration list error must fail")
	}
	f.registrations.listErr = nil
	if _, err := f.svc.GetUser(ctx, "not-a-uuid"); err == nil {
		t.Fatal("invalid user id must fail")
	}
}
