// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: identity/service auth provider admin tests
// +----------------------------------------------------------------------
package service

import (
	"context"
	"testing"
	"time"

	"github.com/darkerjoe/lioniam/identity/authn"
	"github.com/darkerjoe/lioniam/identity/domain"
	"github.com/darkerjoe/lioniam/platform/clock"
)

type providerAdminStore struct {
	byID  map[string]domain.AuthProvider
	byKey map[string]string
}

func (s *providerAdminStore) Create(_ context.Context, item domain.AuthProvider) error {
	if _, exists := s.byKey[item.Key]; exists {
		return domain.ErrAuthnConflict
	}
	if s.byID == nil {
		s.byID = map[string]domain.AuthProvider{}
		s.byKey = map[string]string{}
	}
	s.byID[item.ID] = item
	s.byKey[item.Key] = item.ID
	return nil
}
func (s *providerAdminStore) Update(_ context.Context, item domain.AuthProvider) error {
	if _, exists := s.byID[item.ID]; !exists {
		return domain.ErrNotFound
	}
	s.byID[item.ID] = item
	s.byKey[item.Key] = item.ID
	return nil
}
func (s *providerAdminStore) FindByID(_ context.Context, id string) (domain.AuthProvider, error) {
	item, ok := s.byID[id]
	if !ok {
		return domain.AuthProvider{}, domain.ErrNotFound
	}
	return item, nil
}
func (s *providerAdminStore) FindByKey(_ context.Context, key string) (domain.AuthProvider, error) {
	id, ok := s.byKey[key]
	if !ok {
		return domain.AuthProvider{}, domain.ErrNotFound
	}
	return s.byID[id], nil
}
func (s *providerAdminStore) List(_ context.Context, applicationID, method string) ([]domain.AuthProvider, error) {
	var result []domain.AuthProvider
	for _, item := range s.byID {
		if method != "" && item.Method != method {
			continue
		}
		if applicationID != "" && item.ApplicationID != "" && item.ApplicationID != applicationID {
			continue
		}
		result = append(result, item)
	}
	return result, nil
}
func (s *providerAdminStore) ListEnabled(ctx context.Context, applicationID, method string) ([]domain.AuthProvider, error) {
	items, err := s.List(ctx, applicationID, method)
	if err != nil {
		return nil, err
	}
	var result []domain.AuthProvider
	for _, item := range items {
		if item.Enabled {
			result = append(result, item)
		}
	}
	return result, nil
}

func TestAuthProviderAdmin(t *testing.T) {
	now := time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC)
	store := &providerAdminStore{byID: map[string]domain.AuthProvider{}, byKey: map[string]string{}}
	svc, err := NewAuthProviderService(AuthProviderOptions{Providers: store, Audit: &fakeAudit{}, Clock: clock.Fixed{At: now}})
	if err != nil {
		t.Fatal(err)
	}
	provider, err := svc.Create(context.Background(), AuthProviderCreateInput{
		Key: "wechat-web", Method: "wechat", Driver: "wechat", Channel: "web_qr",
		ApplicationID: "019b0000-0000-7000-8000-000000009001",
		Config:        []byte(`{"app_id":"wx"}`), SecretRefs: map[string]string{"app_secret": "LIONIAM_WECHAT_SECRET"},
	}, "admin-1")
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if provider.ID == "" || !provider.Enabled {
		t.Fatalf("provider = %+v", provider)
	}
	if _, err := svc.Create(context.Background(), AuthProviderCreateInput{Key: "wechat-web", Method: "wechat", Driver: "wechat"}, "admin-1"); err == nil {
		t.Fatal("duplicate provider must fail")
	}
	if items, err := svc.List(context.Background(), "", "wechat"); err != nil || len(items) != 1 {
		t.Fatalf("list = %+v err=%v", items, err)
	}
	if _, err := svc.Get(context.Background(), "missing"); err == nil {
		t.Fatal("missing provider get must fail")
	}
	if _, err := svc.Create(context.Background(), AuthProviderCreateInput{
		Key: "bad-app", Method: "wechat", Driver: "wechat", ApplicationID: "not-a-uuid",
	}, "admin-1"); err == nil {
		t.Fatal("invalid application id must fail")
	}
	if _, err := svc.Create(context.Background(), AuthProviderCreateInput{Key: "no-method", Driver: "wechat"}, "admin-1"); err == nil {
		t.Fatal("missing method must fail")
	}
	got, err := svc.Get(context.Background(), provider.ID)
	if err != nil || got.Key != "wechat-web" {
		t.Fatalf("Get = %+v err=%v", got, err)
	}
	newKey := "wechat-web-2"
	identitySpace := "wechat-op"
	channel := "mini_program"
	updated, err := svc.Update(context.Background(), provider.ID, AuthProviderUpdateInput{
		Key: &newKey, Channel: &channel, IdentitySpace: &identitySpace,
		Config: []byte(`{"app_id":"wx2"}`), SecretRefs: map[string]string{"app_secret": "LIONIAM_WECHAT_SECRET"},
	}, "admin-1")
	if err != nil || updated.Key != newKey || updated.IdentitySpace != identitySpace {
		t.Fatalf("Update fields = %+v err=%v", updated, err)
	}
	disabled := false
	updated, err = svc.Update(context.Background(), provider.ID, AuthProviderUpdateInput{Enabled: &disabled}, "admin-1")
	if err != nil || updated.Enabled {
		t.Fatalf("Update = %+v err=%v", updated, err)
	}
	if _, err := svc.Create(context.Background(), AuthProviderCreateInput{Key: "bad key", Method: "wechat", Driver: "wechat"}, "admin-1"); err == nil {
		t.Fatal("invalid key must fail")
	}
	if _, err := svc.Update(context.Background(), "missing", AuthProviderUpdateInput{}, "admin-1"); err == nil {
		t.Fatal("missing provider must fail")
	}
	if _, err := NewAuthProviderService(AuthProviderOptions{}); err == nil {
		t.Fatal("provider service without repository must fail")
	}
	strict, err := NewAuthProviderService(AuthProviderOptions{
		Providers: store, Registry: authn.NewRegistry(), Audit: &fakeAudit{}, Clock: clock.Fixed{At: now},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := strict.Create(context.Background(), AuthProviderCreateInput{
		Key: "unknown-driver", Method: "wechat", Driver: "missing",
	}, "admin-1"); err == nil {
		t.Fatal("unregistered driver must fail")
	}
	svc.opts.Audit = nil
	if _, err := svc.Create(context.Background(), AuthProviderCreateInput{
		Key: "no-audit", Method: "sms", Driver: "sms",
	}, "admin-1"); err != nil {
		t.Fatalf("create without audit writer: %v", err)
	}
}
