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
)

type identityBranchFixture struct {
	svc         *AuthService
	users       *fakeUsers
	credentials *fakeCredentials
	sessions    *fakeSessions
	tokens      *fakeTokens
	outbox      *fakeOutbox
	throttle    *fakeThrottle
	audit       *fakeAudit
}

func newIdentityBranchFixture(t *testing.T) *identityBranchFixture {
	t.Helper()
	svc, outbox, tokens, sessions, throttle := newTestService(t)
	audit := &fakeAudit{}
	svc.opts.Audit = audit
	return &identityBranchFixture{
		svc: svc, users: svc.opts.Users.(*fakeUsers), credentials: svc.opts.Credentials.(*fakeCredentials),
		sessions: sessions, tokens: tokens,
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

func (f *identityBranchFixture) token(raw string, purpose domain.TokenPurpose, subjectType domain.TokenSubjectType, subjectID string, metadata []byte) {
	hash := crypto.HashToken(raw)
	f.tokens.byHash[hash] = domain.OneTimeToken{
		TokenHash: hash, Purpose: purpose, SubjectType: subjectType, SubjectID: subjectID,
		CreatedAt: identityAdminNow, ExpiresAt: identityAdminNow.Add(time.Hour), Metadata: metadata,
	}
}

func (f *identityBranchFixture) session(token, userID string) {
	now := identityAdminNow
	hash := crypto.HashToken(token)
	session := domain.Session{
		ID: ids.MustNew(), TokenHash: hash, UserID: userID, AuthenticatedAt: now,
		CreatedAt: now, LastSeenAt: now, IdleExpiresAt: now.Add(time.Hour), AbsoluteExpiresAt: now.Add(2 * time.Hour),
	}
	f.sessions.byHash[hash] = session
	f.sessions.byID[session.ID] = session
}

func auditEventWithInvalidIP() auditdomain.AuditEvent {
	return auditdomain.AuditEvent{ActorIP: "not-an-ip"}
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
	if _, err := f.svc.GetUser(ctx, "not-a-uuid"); err == nil {
		t.Fatal("invalid user id must fail")
	}
}
