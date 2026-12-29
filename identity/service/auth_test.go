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

func newTestService(t *testing.T) (*AuthService, *fakeOutbox, *fakeTokens, *fakeSessions, *fakeThrottle) {
	t.Helper()
	outbox := &fakeOutbox{}
	throttle := &fakeThrottle{failures: map[string]int{}, blocked: map[string]bool{}}
	tokens := &fakeTokens{byHash: map[string]domain.OneTimeToken{}}
	sessions := &fakeSessions{byHash: map[string]domain.Session{}, byID: map[string]domain.Session{}}
	svc, err := New(Options{
		Users:              &fakeUsers{byID: map[string]domain.User{}, byEmail: map[string]string{}},
		Credentials:        &fakeCredentials{byUser: map[string]domain.Credential{}},
		Sessions:           sessions,
		Tokens:             tokens,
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
	return svc, outbox, tokens, sessions, throttle
}

var tokenPattern = regexp.MustCompile(`token=([A-Za-z0-9_.-]+)`)

func tokenFromEmail(t *testing.T, payload auditdomain.EmailSendPayload) string {
	t.Helper()
	match := tokenPattern.FindStringSubmatch(payload.Text)
	if len(match) != 2 {
		t.Fatalf("no token in email text: %q", payload.Text)
	}
	return match[1]
}

type fakeInvitationService struct {
	invitation     tenancydomain.Invitation
	acceptedUserID string
	findErr        error
	acceptErr      error
}

func (f *fakeInvitationService) FindPendingByTokenHash(context.Context, string, time.Time) (tenancydomain.Invitation, error) {
	if f.findErr != nil {
		return tenancydomain.Invitation{}, f.findErr
	}
	return f.invitation, nil
}

func (f *fakeInvitationService) AcceptInvitation(_ context.Context, _ tenancydomain.Invitation, userID string, _ time.Time) error {
	if f.acceptErr != nil {
		return f.acceptErr
	}
	f.acceptedUserID = userID
	return nil
}

func TestNewValidation(t *testing.T) {
	valid := Options{
		Users:       &fakeUsers{byID: map[string]domain.User{}, byEmail: map[string]string{}},
		Credentials: &fakeCredentials{byUser: map[string]domain.Credential{}},
		Sessions:    &fakeSessions{byHash: map[string]domain.Session{}, byID: map[string]domain.Session{}},
		Tokens:      &fakeTokens{byHash: map[string]domain.OneTimeToken{}},
		Tx:          fakeTx{}, Outbox: &fakeOutbox{}, AuthUIBaseURL: "https://auth.example.com",
	}
	for _, mutate := range []func(*Options){
		func(o *Options) { o.Users = nil },
		func(o *Options) { o.Credentials = nil },
		func(o *Options) { o.Sessions = nil },
		func(o *Options) { o.Tokens = nil },
		func(o *Options) { o.Tx = nil },
		func(o *Options) { o.Outbox = nil },
	} {
		options := valid
		mutate(&options)
		if _, err := New(options); err == nil {
			t.Fatal("New must reject missing dependencies")
		}
	}
	if _, err := New(valid); err != nil {
		t.Fatalf("New valid options: %v", err)
	}
}

func TestActivateWithInvitationToken(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	outbox := &fakeOutbox{}
	users := &fakeUsers{byID: map[string]domain.User{}, byEmail: map[string]string{}}
	credentials := &fakeCredentials{byUser: map[string]domain.Credential{}}
	sessions := &fakeSessions{byHash: map[string]domain.Session{}, byID: map[string]domain.Session{}}
	tokens := &fakeTokens{byHash: map[string]domain.OneTimeToken{}}
	invitations := &fakeInvitationService{invitation: tenancydomain.Invitation{
		ID: "inv-1", TenantID: "tenant-1", Email: "invited@example.com",
		Status: tenancydomain.InvitationPending, ExpiresAt: now.Add(time.Hour),
	}}
	svc, err := New(Options{
		Users: users, Credentials: credentials, Sessions: sessions,
		Tokens: tokens, Tx: fakeTx{}, Outbox: outbox,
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

func TestOutboxEmailEncrypted(t *testing.T) {
	ctx := context.Background()
	svc, outbox, _, _, _ := newTestService(t)
	cipher, err := crypto.NewEmailCipher("MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=")
	if err != nil {
		t.Fatalf("NewEmailCipher: %v", err)
	}
	svc.opts.EmailCipher = cipher
	if _, err := svc.BootstrapActiveUser(ctx, "encrypt@example.com", "Encrypt", "valid password 123"); err != nil {
		t.Fatalf("BootstrapActiveUser: %v", err)
	}
	outbox.events = nil
	if err := svc.RequestPasswordReset(ctx, "encrypt@example.com", ""); err != nil {
		t.Fatalf("RequestPasswordReset: %v", err)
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

func TestPasswordResetRateLimited(t *testing.T) {
	ctx := context.Background()
	svc, _, _, _, _ := newTestService(t)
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
	svc, _, _, _, _ := newTestService(t)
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
	svc, outbox, _, _, _ := newTestService(t)
	if _, err := svc.BootstrapActiveUser(ctx, "bob@example.com", "Bob", "first valid password"); err != nil {
		t.Fatalf("BootstrapActiveUser: %v", err)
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
