// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM identity/service/auth_test
// +----------------------------------------------------------------------
package service

import (
	"context"
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"time"

	auditdomain "github.com/darkerjoe/lioniam/audit/domain"
	"github.com/darkerjoe/lioniam/identity/domain"
	"github.com/darkerjoe/lioniam/platform/clock"
	"github.com/darkerjoe/lioniam/platform/crypto"
	tenancydomain "github.com/darkerjoe/lioniam/tenancy/domain"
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

func (f *fakeOutbox) lastEmail() auditdomain.EmailSendPayload {
	var payload auditdomain.EmailSendPayload
	for i := len(f.events) - 1; i >= 0; i-- {
		if f.events[i].EventType != auditdomain.EventEmailSend {
			continue
		}
		_ = json.Unmarshal(f.events[i].Payload, &payload)
		return payload
	}
	return payload
}

type fakeUsers struct {
	byID    map[string]domain.User
	byEmail map[string]string

	findIDErr          error
	findEmailErr       error
	createErr          error
	updateErr          error
	updateLastLoginErr error
	listErr            error
}

func (f *fakeUsers) FindByID(_ context.Context, id string) (domain.User, error) {
	if f.findIDErr != nil {
		return domain.User{}, f.findIDErr
	}
	user, ok := f.byID[id]
	if !ok {
		return domain.User{}, domain.ErrNotFound
	}
	return user, nil
}

func (f *fakeUsers) FindByEmail(_ context.Context, email string) (domain.User, error) {
	if f.findEmailErr != nil {
		return domain.User{}, f.findEmailErr
	}
	id, ok := f.byEmail[email]
	if !ok {
		return domain.User{}, domain.ErrNotFound
	}
	return f.byID[id], nil
}

func (f *fakeUsers) Create(_ context.Context, user domain.User) error {
	if f.createErr != nil {
		return f.createErr
	}
	f.byID[user.ID()] = user
	f.byEmail[user.Email()] = user.ID()
	return nil
}

func (f *fakeUsers) Update(_ context.Context, user domain.User) error {
	if f.updateErr != nil {
		return f.updateErr
	}
	f.byID[user.ID()] = user
	return nil
}

func (f *fakeUsers) UpdateLastLogin(_ context.Context, id string, at time.Time) error {
	if f.updateLastLoginErr != nil {
		return f.updateLastLoginErr
	}
	user := f.byID[id]
	updated, err := user.RecordLogin(at)
	if err != nil {
		return err
	}
	f.byID[id] = updated
	return nil
}

func (f *fakeUsers) List(_ context.Context, _, _ string, _, _ int) ([]domain.User, int64, error) {
	if f.listErr != nil {
		return nil, 0, f.listErr
	}
	result := make([]domain.User, 0, len(f.byID))
	for _, user := range f.byID {
		result = append(result, user)
	}
	return result, int64(len(result)), nil
}

type fakeCredentials struct {
	byUser    map[string]domain.Credential
	findErr   error
	upsertErr error
}

func (f *fakeCredentials) FindByUserID(_ context.Context, userID, credentialType string) (domain.Credential, error) {
	if f.findErr != nil {
		return domain.Credential{}, f.findErr
	}
	credential, ok := f.byUser[userID]
	if !ok || credential.Type != credentialType {
		return domain.Credential{}, domain.ErrNotFound
	}
	return credential, nil
}

func (f *fakeCredentials) Upsert(_ context.Context, credential domain.Credential) error {
	if f.upsertErr != nil {
		return f.upsertErr
	}
	f.byUser[credential.UserID] = credential
	return nil
}

type fakeSessions struct {
	byHash map[string]domain.Session
	byID   map[string]domain.Session

	createErr       error
	findErr         error
	touchErr        error
	revokeErr       error
	revokeByUserErr error
}

func (f *fakeSessions) Create(_ context.Context, session domain.Session) error {
	if f.createErr != nil {
		return f.createErr
	}
	f.byHash[session.TokenHash] = session
	f.byID[session.ID] = session
	return nil
}

func (f *fakeSessions) FindActiveByTokenHash(_ context.Context, tokenHash string, now time.Time) (domain.Session, error) {
	if f.findErr != nil {
		return domain.Session{}, f.findErr
	}
	session, ok := f.byHash[tokenHash]
	if !ok || session.RevokedAt != nil || !session.IdleExpiresAt.After(now) || !session.AbsoluteExpiresAt.After(now) {
		return domain.Session{}, domain.ErrNotFound
	}
	return session, nil
}

func (f *fakeSessions) Touch(_ context.Context, id string, lastSeen, idleExpiresAt time.Time) error {
	if f.touchErr != nil {
		return f.touchErr
	}
	session := f.byID[id]
	session.LastSeenAt = lastSeen
	session.IdleExpiresAt = idleExpiresAt
	f.byID[id] = session
	f.byHash[session.TokenHash] = session
	return nil
}

func (f *fakeSessions) Revoke(_ context.Context, id, reason string, at time.Time) error {
	if f.revokeErr != nil {
		return f.revokeErr
	}
	session := f.byID[id]
	session.RevokedAt = &at
	session.RevokeReason = reason
	f.byID[id] = session
	f.byHash[session.TokenHash] = session
	return nil
}

func (f *fakeSessions) RevokeByUserID(_ context.Context, userID, reason string, at time.Time) error {
	if f.revokeByUserErr != nil {
		return f.revokeByUserErr
	}
	for _, session := range f.byID {
		if session.UserID == userID && session.RevokedAt == nil {
			session.RevokedAt = &at
			session.RevokeReason = reason
			f.byID[session.ID] = session
			f.byHash[session.TokenHash] = session
		}
	}
	return nil
}

type fakeTokens struct {
	byHash        map[string]domain.OneTimeToken
	createErr     error
	consumeErr    error
	invalidateErr error
}

func (f *fakeTokens) Create(_ context.Context, token domain.OneTimeToken) error {
	if f.createErr != nil {
		return f.createErr
	}
	f.byHash[token.TokenHash] = token
	return nil
}

func (f *fakeTokens) Consume(_ context.Context, tokenHash string, purpose domain.TokenPurpose, now time.Time) (domain.OneTimeToken, error) {
	if f.consumeErr != nil {
		return domain.OneTimeToken{}, f.consumeErr
	}
	token, ok := f.byHash[tokenHash]
	if !ok || token.Purpose != purpose || token.ConsumedAt != nil || !token.ExpiresAt.After(now) {
		return domain.OneTimeToken{}, domain.ErrNotFound
	}
	token.ConsumedAt = &now
	f.byHash[tokenHash] = token
	return token, nil
}

func (f *fakeTokens) InvalidateBySubject(_ context.Context, subjectType domain.TokenSubjectType, subjectID string, purpose domain.TokenPurpose, now time.Time) error {
	if f.invalidateErr != nil {
		return f.invalidateErr
	}
	for hash, token := range f.byHash {
		if token.SubjectType == subjectType && token.SubjectID == subjectID && token.Purpose == purpose && token.ConsumedAt == nil {
			token.ConsumedAt = &now
			f.byHash[hash] = token
		}
	}
	return nil
}

type fakeRegistrations struct {
	byID map[string]domain.RegistrationRequest

	createErr  error
	findErr    error
	updateErr  error
	listErr    error
	latestErr  error
	pendingErr error
}

func (f *fakeRegistrations) Create(_ context.Context, request domain.RegistrationRequest) error {
	if f.createErr != nil {
		return f.createErr
	}
	f.byID[request.ID] = request
	return nil
}

func (f *fakeRegistrations) FindByID(_ context.Context, id string) (domain.RegistrationRequest, error) {
	if f.findErr != nil {
		return domain.RegistrationRequest{}, f.findErr
	}
	request, ok := f.byID[id]
	if !ok {
		return domain.RegistrationRequest{}, domain.ErrNotFound
	}
	return request, nil
}

func (f *fakeRegistrations) FindLatestOpenByEmail(_ context.Context, email string) (domain.RegistrationRequest, error) {
	if f.latestErr != nil {
		return domain.RegistrationRequest{}, f.latestErr
	}
	for _, request := range f.byID {
		if request.Email == email && (request.Status == domain.RegistrationPendingEmailVerification ||
			request.Status == domain.RegistrationPendingReview || request.Status == domain.RegistrationApprovedPendingActivation) {
			return request, nil
		}
	}
	return domain.RegistrationRequest{}, domain.ErrNotFound
}

func (f *fakeRegistrations) FindPendingReviewByEmail(_ context.Context, email string) (domain.RegistrationRequest, error) {
	if f.pendingErr != nil {
		return domain.RegistrationRequest{}, f.pendingErr
	}
	for _, request := range f.byID {
		if request.Email == email && request.Status == domain.RegistrationPendingReview {
			return request, nil
		}
	}
	return domain.RegistrationRequest{}, domain.ErrNotFound
}

func (f *fakeRegistrations) Update(_ context.Context, request domain.RegistrationRequest) error {
	if f.updateErr != nil {
		return f.updateErr
	}
	f.byID[request.ID] = request
	return nil
}

func (f *fakeRegistrations) List(_ context.Context, _, _ string, _, _ int) ([]domain.RegistrationRequest, int64, error) {
	if f.listErr != nil {
		return nil, 0, f.listErr
	}
	result := make([]domain.RegistrationRequest, 0, len(f.byID))
	for _, request := range f.byID {
		result = append(result, request)
	}
	return result, int64(len(result)), nil
}

type fakeThrottle struct {
	failures map[string]int
	blocked  map[string]bool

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

func (f *fakeThrottle) RecordFailure(_ context.Context, key string, _ time.Time, _ time.Duration, maxFailures int) (bool, error) {
	if f.recordErr != nil {
		return false, f.recordErr
	}
	f.failures[key]++
	if f.failures[key] >= maxFailures {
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

func newTestService(t *testing.T) (*AuthService, *fakeOutbox, *fakeTokens, *fakeRegistrations, *fakeSessions, *fakeThrottle) {
	t.Helper()
	outbox := &fakeOutbox{}
	throttle := &fakeThrottle{failures: map[string]int{}, blocked: map[string]bool{}}
	tokens := &fakeTokens{byHash: map[string]domain.OneTimeToken{}}
	registrations := &fakeRegistrations{byID: map[string]domain.RegistrationRequest{}}
	sessions := &fakeSessions{byHash: map[string]domain.Session{}, byID: map[string]domain.Session{}}
	svc, err := New(Options{
		Users:              &fakeUsers{byID: map[string]domain.User{}, byEmail: map[string]string{}},
		Credentials:        &fakeCredentials{byUser: map[string]domain.Credential{}},
		Sessions:           sessions,
		Tokens:             tokens,
		Registrations:      registrations,
		Tx:                 fakeTx{},
		Outbox:             outbox,
		Throttle:           throttle,
		Clock:              clock.Fixed{At: time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)},
		AuthUIBaseURL:      "https://iam.example.com/auth",
		SessionIdleTTL:     30 * time.Minute,
		SessionAbsoluteTTL: 12 * time.Hour,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return svc, outbox, tokens, registrations, sessions, throttle
}

var tokenPattern = regexp.MustCompile(`token=([A-Za-z0-9_-]+)`)

func tokenFromEmail(t *testing.T, payload auditdomain.EmailSendPayload) string {
	t.Helper()
	match := tokenPattern.FindStringSubmatch(payload.Text)
	if len(match) != 2 {
		t.Fatalf("no token in email text: %q", payload.Text)
	}
	return match[1]
}

func TestRegistrationToLoginFlow(t *testing.T) {
	ctx := context.Background()
	svc, outbox, _, registrations, _, _ := newTestService(t)

	registered, err := svc.Register(ctx, RegisterInput{Email: "Alice@Example.com", DisplayName: "Alice"})
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	if registered.Status != domain.RegistrationPendingEmailVerification {
		t.Fatalf("register status = %s", registered.Status)
	}
	verifyToken := tokenFromEmail(t, outbox.lastEmail())
	if _, err := svc.VerifyEmail(ctx, verifyToken); err != nil {
		t.Fatalf("VerifyEmail: %v", err)
	}
	if registrations.byID[registered.RequestID].Status != domain.RegistrationPendingReview {
		t.Fatalf("status after verify = %s", registrations.byID[registered.RequestID].Status)
	}

	if _, err := svc.ApproveRegistration(ctx, ApproveRegistrationInput{RequestID: registered.RequestID, ReviewerUserID: "admin-1"}); err != nil {
		t.Fatalf("ApproveRegistration: %v", err)
	}
	activationToken := tokenFromEmail(t, outbox.lastEmail())
	if err := svc.Activate(ctx, activationToken, "correct horse battery staple"); err != nil {
		t.Fatalf("Activate: %v", err)
	}
	if registrations.byID[registered.RequestID].Status != domain.RegistrationCompleted {
		t.Fatalf("status after activate = %s", registrations.byID[registered.RequestID].Status)
	}

	login, err := svc.Login(ctx, LoginInput{Identifier: "alice@example.com", Password: "correct horse battery staple", IP: "127.0.0.1", UserAgent: "test"})
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	session, err := svc.CurrentSession(ctx, login.SessionToken)
	if err != nil {
		t.Fatalf("CurrentSession: %v", err)
	}
	if session.User.ID() != login.User.ID() {
		t.Fatalf("session user = %s, want %s", session.User.ID(), login.User.ID())
	}
	if err := svc.Logout(ctx, login.SessionToken); err != nil {
		t.Fatalf("Logout: %v", err)
	}
	if _, err := svc.CurrentSession(ctx, login.SessionToken); err == nil {
		t.Fatal("session should be invalid after logout")
	}
	if _, err := svc.Login(ctx, LoginInput{Identifier: "alice@example.com", Password: "wrong password"}); err == nil {
		t.Fatal("wrong password should fail")
	}
}

type fakeInvitationService struct {
	invitation     tenancydomain.Invitation
	acceptedUserID string
	findErr        error
	acceptErr      error
}

func (f *fakeInvitationService) FindPendingByTokenHash(_ context.Context, tokenHash string, now time.Time) (tenancydomain.Invitation, error) {
	if f.findErr != nil {
		return tenancydomain.Invitation{}, f.findErr
	}
	if tokenHash != crypto.HashToken("invitation-token") || f.invitation.Status != tenancydomain.InvitationPending || !f.invitation.ExpiresAt.After(now) {
		return tenancydomain.Invitation{}, tenancydomain.ErrNotFound
	}
	return f.invitation, nil
}

func (f *fakeInvitationService) AcceptInvitation(_ context.Context, invitation tenancydomain.Invitation, userID string, now time.Time) error {
	if f.acceptErr != nil {
		return f.acceptErr
	}
	if invitation.ID != f.invitation.ID {
		return tenancydomain.ErrNotFound
	}
	f.acceptedUserID = userID
	f.invitation.Status = tenancydomain.InvitationAccepted
	f.invitation.AcceptedByUserID = userID
	f.invitation.AcceptedAt = &now
	return nil
}

func TestActivateWithInvitationToken(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	outbox := &fakeOutbox{}
	users := &fakeUsers{byID: map[string]domain.User{}, byEmail: map[string]string{}}
	credentials := &fakeCredentials{byUser: map[string]domain.Credential{}}
	sessions := &fakeSessions{byHash: map[string]domain.Session{}, byID: map[string]domain.Session{}}
	tokens := &fakeTokens{byHash: map[string]domain.OneTimeToken{}}
	registrations := &fakeRegistrations{byID: map[string]domain.RegistrationRequest{}}
	invitations := &fakeInvitationService{invitation: tenancydomain.Invitation{
		ID: "inv-1", TenantID: "tenant-1", Email: "invited@example.com",
		Status: tenancydomain.InvitationPending, ExpiresAt: now.Add(time.Hour),
	}}
	svc, err := New(Options{
		Users: users, Credentials: credentials, Sessions: sessions,
		Tokens: tokens, Registrations: registrations, Tx: fakeTx{}, Outbox: outbox,
		Invitations: invitations, Clock: clock.Fixed{At: now},
		AuthUIBaseURL: "https://iam.example.com/auth",
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := svc.Activate(ctx, "invitation-token", "invited user password"); err != nil {
		t.Fatalf("Activate invitation: %v", err)
	}
	user, err := users.FindByEmail(ctx, "invited@example.com")
	if err != nil {
		t.Fatalf("find invited user: %v", err)
	}
	if user.Status() != domain.UserActive || user.DisplayName() != "invited" {
		t.Fatalf("unexpected invited user: %+v", user)
	}
	if len(credentials.byUser) != 1 {
		t.Fatalf("credentials created = %d, want 1", len(credentials.byUser))
	}
	if invitations.acceptedUserID != user.ID() {
		t.Fatalf("accepted user = %q, want %q", invitations.acceptedUserID, user.ID())
	}
}

type fakeAudit struct {
	events []auditdomain.AuditEvent
	err    error
}

func (f *fakeAudit) Record(_ context.Context, event auditdomain.AuditEvent) error {
	if f.err != nil {
		return f.err
	}
	f.events = append(f.events, event)
	return nil
}

func TestSelfReviewDeniedIsAudited(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	reviewerID := "019b0000-0000-7000-8000-000000000099"
	reviewer, err := domain.NewUser(domain.NewUserParams{
		ID: reviewerID, Email: "self@example.com", DisplayName: "Self", Status: domain.UserActive,
		CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("new reviewer: %v", err)
	}
	users := &fakeUsers{byID: map[string]domain.User{
		reviewerID: reviewer,
	}, byEmail: map[string]string{"self@example.com": reviewerID}}
	registrations := &fakeRegistrations{byID: map[string]domain.RegistrationRequest{
		"req-1": {ID: "req-1", Email: "self@example.com", DisplayName: "Self", Status: domain.RegistrationPendingReview, CreatedAt: now, UpdatedAt: now},
	}}
	audit := &fakeAudit{}
	svc, err := New(Options{
		Users: users, Credentials: &fakeCredentials{byUser: map[string]domain.Credential{}},
		Sessions: &fakeSessions{byHash: map[string]domain.Session{}, byID: map[string]domain.Session{}},
		Tokens:   &fakeTokens{byHash: map[string]domain.OneTimeToken{}}, Registrations: registrations,
		Tx: fakeTx{}, Outbox: &fakeOutbox{}, Audit: audit, Clock: clock.Fixed{At: now},
		AuthUIBaseURL: "https://iam.example.com/auth",
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	_, err = svc.ApproveRegistration(ctx, ApproveRegistrationInput{RequestID: "req-1", ReviewerUserID: reviewerID})
	appErr, ok := err.(*domain.Error)
	if !ok || appErr.BusinessCode != 40300 {
		t.Fatalf("expected forbidden self-review, got %T %v", err, err)
	}
	if len(audit.events) != 1 || audit.events[0].Action != "registration.approval_denied" || audit.events[0].Result != "denied" || audit.events[0].Reason != "self_review" {
		t.Fatalf("unexpected audits: %+v", audit.events)
	}
}

func TestOutboxEmailEncrypted(t *testing.T) {
	ctx := context.Background()
	svc, outbox, _, _, _, _ := newTestService(t)
	cipher, err := crypto.NewEmailCipher("MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=")
	if err != nil {
		t.Fatalf("NewEmailCipher: %v", err)
	}
	svc.opts.EmailCipher = cipher
	if _, err := svc.Register(ctx, RegisterInput{Email: "encrypt@example.com", DisplayName: "Encrypt"}); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if len(outbox.events) != 1 {
		t.Fatalf("outbox events = %d, want 1", len(outbox.events))
	}
	raw := string(outbox.events[0].Payload)
	if strings.Contains(raw, "token=") {
		t.Fatalf("outbox payload contains plaintext token: %s", raw)
	}
	var payload auditdomain.EmailSendPayload
	if err := json.Unmarshal(outbox.events[0].Payload, &payload); err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	if payload.Text != "" || payload.TextCiphertext == "" {
		t.Fatalf("expected encrypted-only payload, got %+v", payload)
	}
	plaintext, err := cipher.OpenString(payload.TextCiphertext)
	if err != nil || !strings.Contains(plaintext, "token=") {
		t.Fatalf("decrypted email = %q, %v", plaintext, err)
	}
}

func TestRegistrationRateLimited(t *testing.T) {
	ctx := context.Background()
	svc, _, _, _, _, _ := newTestService(t)
	for i := 0; i < 5; i++ {
		if _, err := svc.Register(ctx, RegisterInput{Email: "register-limit@example.com", DisplayName: "Limit"}); err != nil {
			if i == 0 {
				t.Fatalf("first Register: %v", err)
			}
			if appErr, ok := err.(*domain.Error); !ok || appErr.BusinessCode != 41005 {
				t.Fatalf("attempt %d: unexpected error %v", i+1, err)
			}
		}
	}
	_, err := svc.Register(ctx, RegisterInput{Email: "register-limit@example.com", DisplayName: "Limit"})
	appErr, ok := err.(*domain.Error)
	if !ok || appErr.BusinessCode != 42900 {
		t.Fatalf("expected rate limit, got %T %v", err, err)
	}
}

func TestPasswordResetRateLimited(t *testing.T) {
	ctx := context.Background()
	svc, _, _, _, _, _ := newTestService(t)
	if _, err := svc.BootstrapActiveUser(ctx, "reset-limit@example.com", "Reset", "valid password 123"); err != nil {
		t.Fatalf("BootstrapActiveUser: %v", err)
	}
	for i := 0; i < 5; i++ {
		if err := svc.RequestPasswordReset(ctx, "reset-limit@example.com", ""); err != nil {
			t.Fatalf("reset attempt %d: %v", i+1, err)
		}
	}
	err := svc.RequestPasswordReset(ctx, "reset-limit@example.com", "")
	appErr, ok := err.(*domain.Error)
	if !ok || appErr.BusinessCode != 42900 {
		t.Fatalf("expected rate limit, got %T %v", err, err)
	}
}

func TestLoginRateLimitedAfterFailures(t *testing.T) {
	ctx := context.Background()
	svc, _, _, _, _, _ := newTestService(t)
	if _, err := svc.BootstrapActiveUser(ctx, "rate@example.com", "Rate", "valid password 123"); err != nil {
		t.Fatalf("BootstrapActiveUser: %v", err)
	}
	for i := 0; i < 5; i++ {
		if _, err := svc.Login(ctx, LoginInput{Identifier: "rate@example.com", Password: "wrong password 123"}); err == nil {
			t.Fatalf("attempt %d: expected invalid credentials", i+1)
		}
	}
	_, err := svc.Login(ctx, LoginInput{Identifier: "rate@example.com", Password: "valid password 123"})
	if err == nil {
		t.Fatal("expected rate limited login")
	}
	appErr, ok := err.(*domain.Error)
	if !ok || appErr.BusinessCode != 42900 {
		t.Fatalf("expected rate limit error, got %T %v", err, err)
	}
}

func TestPasswordResetFlow(t *testing.T) {
	ctx := context.Background()
	svc, outbox, _, _, _, _ := newTestService(t)
	registered, err := svc.Register(ctx, RegisterInput{Email: "bob@example.com", DisplayName: "Bob"})
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	if _, err := svc.VerifyEmail(ctx, tokenFromEmail(t, outbox.lastEmail())); err != nil {
		t.Fatalf("VerifyEmail: %v", err)
	}
	if _, err := svc.ApproveRegistration(ctx, ApproveRegistrationInput{RequestID: registered.RequestID, ReviewerUserID: "admin-1"}); err != nil {
		t.Fatalf("ApproveRegistration: %v", err)
	}
	if err := svc.Activate(ctx, tokenFromEmail(t, outbox.lastEmail()), "first valid password"); err != nil {
		t.Fatalf("Activate: %v", err)
	}
	if err := svc.RequestPasswordReset(ctx, "bob@example.com", ""); err != nil {
		t.Fatalf("RequestPasswordReset: %v", err)
	}
	resetToken := tokenFromEmail(t, outbox.lastEmail())
	if err := svc.ResetPassword(ctx, resetToken, "second valid password"); err != nil {
		t.Fatalf("ResetPassword: %v", err)
	}
	if _, err := svc.Login(ctx, LoginInput{Identifier: "bob@example.com", Password: "first valid password"}); err == nil {
		t.Fatal("old password should fail after reset")
	}
	if _, err := svc.Login(ctx, LoginInput{Identifier: "bob@example.com", Password: "second valid password"}); err != nil {
		t.Fatalf("login with new password: %v", err)
	}
}
