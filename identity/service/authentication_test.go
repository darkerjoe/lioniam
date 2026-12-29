// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: identity/service 通用密码登录测试
// +----------------------------------------------------------------------
package service

import (
	"context"
	"testing"
	"time"

	"github.com/darkerjoe/lioniam/identity/authn"
	"github.com/darkerjoe/lioniam/identity/domain"
	"github.com/darkerjoe/lioniam/platform/clock"
	"github.com/darkerjoe/lioniam/platform/crypto"
)

type fakeAuthenticators struct {
	byID      map[string]domain.Authenticator
	createErr error
}

func (f *fakeAuthenticators) Create(_ context.Context, item domain.Authenticator) error {
	if f.createErr != nil {
		return f.createErr
	}
	if f.byID == nil {
		f.byID = map[string]domain.Authenticator{}
	}
	f.byID[item.ID] = item
	return nil
}
func (f *fakeAuthenticators) Update(context.Context, domain.Authenticator) error { return nil }
func (f *fakeAuthenticators) FindByID(_ context.Context, id string) (domain.Authenticator, error) {
	if item, ok := f.byID[id]; ok {
		return item, nil
	}
	return domain.Authenticator{}, domain.ErrNotFound
}
func (f *fakeAuthenticators) FindByUserID(_ context.Context, userID string) ([]domain.Authenticator, error) {
	var result []domain.Authenticator
	for _, item := range f.byID {
		if item.UserID == userID {
			result = append(result, item)
		}
	}
	return result, nil
}
func (f *fakeAuthenticators) Revoke(_ context.Context, id, _ string, now time.Time) error {
	if item, ok := f.byID[id]; ok {
		item.Status = domain.AuthenticatorRevoked
		item.UpdatedAt = now
		f.byID[id] = item
	}
	return nil
}

type fakeAliases struct {
	byKey         map[string]domain.IdentityAlias
	createErr     error
	findErr       error
	findByUserErr error
	deleteErr     error
}

func (f *fakeAliases) Create(_ context.Context, item domain.IdentityAlias) error {
	if f.createErr != nil {
		return f.createErr
	}
	key := item.Namespace + ":" + item.AliasType + ":" + item.AliasValue
	if _, exists := f.byKey[key]; exists {
		return domain.ErrAuthnConflict
	}
	if f.byKey == nil {
		f.byKey = map[string]domain.IdentityAlias{}
	}
	f.byKey[key] = item
	return nil
}
func (f *fakeAliases) FindByKey(_ context.Context, namespace, aliasType, value string) (domain.IdentityAlias, error) {
	if f.findErr != nil {
		return domain.IdentityAlias{}, f.findErr
	}
	if item, ok := f.byKey[namespace+":"+aliasType+":"+value]; ok {
		return item, nil
	}
	return domain.IdentityAlias{}, domain.ErrNotFound
}
func (f *fakeAliases) FindByUserID(_ context.Context, userID string) ([]domain.IdentityAlias, error) {
	if f.findByUserErr != nil {
		return nil, f.findByUserErr
	}
	var result []domain.IdentityAlias
	for _, item := range f.byKey {
		if item.UserID == userID {
			result = append(result, item)
		}
	}
	return result, nil
}
func (f *fakeAliases) Delete(_ context.Context, id string) error {
	if f.deleteErr != nil {
		return f.deleteErr
	}
	for key, item := range f.byKey {
		if item.ID == id {
			delete(f.byKey, key)
		}
	}
	return nil
}

type fakeChallenges struct{}

func (f *fakeChallenges) Create(context.Context, domain.AuthChallenge) error { return nil }
func (f *fakeChallenges) Update(context.Context, domain.AuthChallenge) error { return nil }
func (f *fakeChallenges) FindByID(context.Context, string) (domain.AuthChallenge, error) {
	return domain.AuthChallenge{}, domain.ErrNotFound
}
func (f *fakeChallenges) Consume(context.Context, string, time.Time) error { return nil }

type fakeProviders struct{}

func (f *fakeProviders) FindByID(context.Context, string) (domain.AuthProvider, error) {
	return domain.AuthProvider{}, domain.ErrNotFound
}
func (f *fakeProviders) FindByKey(context.Context, string) (domain.AuthProvider, error) {
	return domain.AuthProvider{}, domain.ErrNotFound
}
func (f *fakeProviders) Create(context.Context, domain.AuthProvider) error { return nil }
func (f *fakeProviders) Update(context.Context, domain.AuthProvider) error { return nil }
func (f *fakeProviders) List(context.Context, string, string) ([]domain.AuthProvider, error) {
	return nil, nil
}
func (f *fakeProviders) ListEnabled(context.Context, string, string) ([]domain.AuthProvider, error) {
	return nil, nil
}

func TestLoginPasswordCreatesSession(t *testing.T) {
	now := time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC)
	userID := "019b0000-0000-7000-8000-000000000021"
	authenticatorID := "019b0000-0000-7000-8000-000000000031"
	user, err := domain.NewUser(domain.NewUserParams{
		ID: userID, Email: "driver@example.com", DisplayName: "Driver", Status: domain.UserActive,
		CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("NewUser: %v", err)
	}
	hash, err := crypto.HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	sessions := &fakeSessions{byHash: map[string]domain.Session{}, byID: map[string]domain.Session{}}
	throttle := &fakeThrottle{failures: map[string]int{}, blocked: map[string]bool{}}
	audit := &fakeAudit{}
	svc, err := NewAuthentication(AuthenticationOptions{
		Users: &fakeUsers{byID: map[string]domain.User{userID: user}, byEmail: map[string]string{"driver@example.com": userID}},
		Authenticators: &fakeAuthenticators{byID: map[string]domain.Authenticator{
			authenticatorID: {ID: authenticatorID, UserID: userID, Method: authn.MethodPassword, Driver: "password", SecretHash: hash, Status: domain.AuthenticatorActive},
		}},
		Aliases: &fakeAliases{byKey: map[string]domain.IdentityAlias{
			"global:email:driver@example.com": {UserID: userID, AuthenticatorID: authenticatorID, Namespace: "global", AliasType: "email", AliasValue: "driver@example.com"},
		}},
		Challenges: &fakeChallenges{}, Providers: &fakeProviders{},
		Sessions: sessions, Tx: fakeTx{}, Audit: audit, Registry: authn.NewRegistry(), Throttle: throttle,
		Clock: clock.Fixed{At: now},
	})
	if err != nil {
		t.Fatalf("NewAuthentication: %v", err)
	}
	result, err := svc.LoginPassword(context.Background(), PasswordLoginInput{
		Identifier: "Driver@Example.com", Password: "correct horse battery staple", IP: "127.0.0.1",
	})
	if err != nil {
		t.Fatalf("LoginPassword: %v", err)
	}
	if result.SessionToken == "" || result.User.ID() != userID {
		t.Fatalf("result = %+v", result)
	}
	if methods, err := svc.ListMethods(context.Background(), "app-1"); err != nil || len(methods) != 1 || methods[0] != authn.MethodPassword {
		t.Fatalf("methods = %v err=%v", methods, err)
	}
	if len(sessions.byID) != 1 {
		t.Fatalf("sessions = %+v", sessions.byID)
	}
	for _, session := range sessions.byID {
		if session.AuthMethod != authn.MethodPassword || session.AuthProvider != "password" {
			t.Fatalf("session auth = %+v", session)
		}
	}
	if len(audit.events) == 0 || audit.events[len(audit.events)-1].Action != "login.succeeded" {
		t.Fatalf("audit = %+v", audit.events)
	}
	if _, err := svc.LoginPassword(context.Background(), PasswordLoginInput{
		Identifier: "driver@example.com", Password: "wrong password", IP: "127.0.0.1",
	}); err == nil {
		t.Fatal("wrong password must fail")
	}
	if len(sessions.byID) != 1 {
		t.Fatalf("wrong password created a session: %+v", sessions.byID)
	}
}

func TestLoginPasswordRejectsUnknownAndWrongPassword(t *testing.T) {
	now := time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC)
	svc, err := NewAuthentication(AuthenticationOptions{
		Users:          &fakeUsers{byID: map[string]domain.User{}, byEmail: map[string]string{}},
		Authenticators: &fakeAuthenticators{byID: map[string]domain.Authenticator{}},
		Aliases:        &fakeAliases{byKey: map[string]domain.IdentityAlias{}},
		Challenges:     &fakeChallenges{}, Providers: &fakeProviders{},
		Sessions: &fakeSessions{byHash: map[string]domain.Session{}, byID: map[string]domain.Session{}},
		Tx:       fakeTx{}, Audit: &fakeAudit{}, Registry: authn.NewRegistry(),
		Throttle: &fakeThrottle{failures: map[string]int{}, blocked: map[string]bool{}},
		Clock:    clock.Fixed{At: now},
	})
	if err != nil {
		t.Fatalf("NewAuthentication: %v", err)
	}
	if _, err := svc.LoginPassword(context.Background(), PasswordLoginInput{Identifier: "missing@example.com", Password: "wrong password"}); err == nil {
		t.Fatal("unknown account must fail")
	}
	if _, err := svc.LoginPassword(context.Background(), PasswordLoginInput{Identifier: "", Password: "x"}); err == nil {
		t.Fatal("empty identifier must fail")
	}
}
