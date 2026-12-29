// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: identity/service provider 解析测试
// +----------------------------------------------------------------------
package service

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/darkerjoe/lioniam/identity/authn"
	"github.com/darkerjoe/lioniam/identity/domain"
	"github.com/darkerjoe/lioniam/platform/clock"
)

type fakeSecrets struct {
	values map[string]string
	err    error
}

func (f *fakeSecrets) Resolve(context.Context, []byte) (map[string]string, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.values, nil
}

type missingProviders struct{}

func (m *missingProviders) FindByID(context.Context, string) (domain.AuthProvider, error) {
	return domain.AuthProvider{}, domain.ErrNotFound
}
func (m *missingProviders) FindByKey(context.Context, string) (domain.AuthProvider, error) {
	return domain.AuthProvider{}, domain.ErrNotFound
}
func (m *missingProviders) Create(context.Context, domain.AuthProvider) error { return nil }
func (m *missingProviders) Update(context.Context, domain.AuthProvider) error { return nil }
func (m *missingProviders) List(context.Context, string, string) ([]domain.AuthProvider, error) {
	return nil, nil
}
func (m *missingProviders) ListEnabled(context.Context, string, string) ([]domain.AuthProvider, error) {
	return nil, nil
}

type fakePolicy struct {
	methods []string
	err     error
}

func (f *fakePolicy) AllowedAuthMethods(context.Context, string) ([]string, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.methods, nil
}

func providerTestService(t *testing.T, provider domain.AuthProvider, secrets SecretResolver, policy AuthMethodPolicy, driver authn.Driver) *AuthenticationService {
	t.Helper()
	registry := authn.NewRegistry()
	if driver != nil {
		if err := registry.Register(driver); err != nil {
			t.Fatal(err)
		}
	}
	svc, err := NewAuthentication(AuthenticationOptions{
		Users:          &fakeUsers{byID: map[string]domain.User{}, byEmail: map[string]string{}},
		Authenticators: &fakeAuthenticators{byID: map[string]domain.Authenticator{}},
		Aliases:        &fakeAliases{byKey: map[string]domain.IdentityAlias{}},
		Challenges:     &smsChallenges{byID: map[string]domain.AuthChallenge{}},
		Providers:      &smsProviders{provider: provider},
		Sessions:       &fakeSessions{byHash: map[string]domain.Session{}, byID: map[string]domain.Session{}},
		Tx:             fakeTx{}, Audit: &fakeAudit{}, Registry: registry, Secrets: secrets, Methods: policy,
		Clock: clock.Fixed{At: time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC)},
	})
	if err != nil {
		t.Fatal(err)
	}
	return svc
}

func TestResolveProviderNotFound(t *testing.T) {
	registry := authn.NewRegistry()
	if err := registry.Register(&fakeOTPDriver{}); err != nil {
		t.Fatal(err)
	}
	svc, err := NewAuthentication(AuthenticationOptions{
		Users:          &fakeUsers{byID: map[string]domain.User{}, byEmail: map[string]string{}},
		Authenticators: &fakeAuthenticators{byID: map[string]domain.Authenticator{}},
		Aliases:        &fakeAliases{byKey: map[string]domain.IdentityAlias{}},
		Challenges:     &smsChallenges{byID: map[string]domain.AuthChallenge{}},
		Providers:      &missingProviders{}, Sessions: &fakeSessions{byHash: map[string]domain.Session{}, byID: map[string]domain.Session{}},
		Tx: fakeTx{}, Audit: &fakeAudit{}, Registry: registry, Clock: clock.Fixed{At: time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC)},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := svc.resolveProvider(context.Background(), "app-1", authn.MethodSMS, "missing"); err == nil {
		t.Fatal("missing provider must fail")
	}
	if _, _, _, err := svc.resolveProvider(context.Background(), "app-1", authn.MethodSMS, ""); err == nil {
		t.Fatal("empty provider list must fail")
	}
}

func TestResolveProviderSuccessAndMethodPolicy(t *testing.T) {
	provider := domain.AuthProvider{
		ID: "provider-1", Key: "sms-test", Method: authn.MethodSMS, Driver: authn.MethodSMS,
		ApplicationID: "app-1", Enabled: true, Config: []byte(`{}`),
	}
	svc := providerTestService(t, provider, &fakeSecrets{values: map[string]string{"key": "value"}}, &fakePolicy{methods: []string{authn.MethodSMS}}, &fakeOTPDriver{})
	_, configured, _, err := svc.resolveProvider(context.Background(), "app-1", authn.MethodSMS, "sms-test")
	if err != nil {
		t.Fatalf("resolveProvider: %v", err)
	}
	if configured.Secrets["key"] != "value" || configured.Key != "sms-test" {
		t.Fatalf("configured = %+v", configured)
	}
	if err := svc.methodAllowed(context.Background(), "app-1", authn.MethodWeChat); err == nil {
		t.Fatal("disabled method must be rejected")
	}
}

func TestResolveProviderFailures(t *testing.T) {
	base := domain.AuthProvider{
		ID: "provider-1", Key: "sms-test", Method: authn.MethodSMS, Driver: authn.MethodSMS,
		ApplicationID: "app-1", Enabled: true, Config: []byte(`{}`),
	}
	cases := []struct {
		name     string
		provider domain.AuthProvider
		secrets  SecretResolver
		policy   AuthMethodPolicy
		driver   authn.Driver
	}{
		{name: "disabled", provider: func() domain.AuthProvider { p := base; p.Enabled = false; return p }(), driver: &fakeOTPDriver{}},
		{name: "method mismatch", provider: func() domain.AuthProvider { p := base; p.Method = authn.MethodWeChat; return p }(), driver: &fakeOTPDriver{}},
		{name: "application mismatch", provider: func() domain.AuthProvider { p := base; p.ApplicationID = "other-app"; return p }(), driver: &fakeOTPDriver{}},
		{name: "missing driver", provider: base, driver: nil},
		{name: "secret error", provider: base, secrets: &fakeSecrets{err: errors.New("secret store down")}, driver: &fakeOTPDriver{}},
		{name: "policy error", provider: base, policy: &fakePolicy{err: errors.New("policy store down")}, driver: &fakeOTPDriver{}},
		{name: "policy forbidden", provider: base, policy: &fakePolicy{methods: []string{authn.MethodWeChat}}, driver: &fakeOTPDriver{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc := providerTestService(t, tc.provider, tc.secrets, tc.policy, tc.driver)
			if _, _, _, err := svc.resolveProvider(context.Background(), "app-1", authn.MethodSMS, "sms-test"); err == nil {
				t.Fatal("expected provider resolution failure")
			}
		})
	}
}
