// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: identity/interfaces auth provider admin API tests
// +----------------------------------------------------------------------
package interfaces

import (
	"context"
	"net/http"
	"testing"
	"time"

	auditdomain "github.com/darkerjoe/lioniam/audit/domain"
	identitydomain "github.com/darkerjoe/lioniam/identity/domain"
	identityservice "github.com/darkerjoe/lioniam/identity/service"
	"github.com/darkerjoe/lioniam/platform/clock"
)

type adminProviderStore struct {
	byID map[string]identitydomain.AuthProvider
}

func (s *adminProviderStore) Create(_ context.Context, item identitydomain.AuthProvider) error {
	if s.byID == nil {
		s.byID = map[string]identitydomain.AuthProvider{}
	}
	s.byID[item.ID] = item
	return nil
}
func (s *adminProviderStore) Update(_ context.Context, item identitydomain.AuthProvider) error {
	if _, ok := s.byID[item.ID]; !ok {
		return identitydomain.ErrNotFound
	}
	s.byID[item.ID] = item
	return nil
}
func (s *adminProviderStore) FindByID(_ context.Context, id string) (identitydomain.AuthProvider, error) {
	item, ok := s.byID[id]
	if !ok {
		return identitydomain.AuthProvider{}, identitydomain.ErrNotFound
	}
	return item, nil
}
func (s *adminProviderStore) FindByKey(_ context.Context, key string) (identitydomain.AuthProvider, error) {
	for _, item := range s.byID {
		if item.Key == key {
			return item, nil
		}
	}
	return identitydomain.AuthProvider{}, identitydomain.ErrNotFound
}
func (s *adminProviderStore) List(context.Context, string, string) ([]identitydomain.AuthProvider, error) {
	result := make([]identitydomain.AuthProvider, 0, len(s.byID))
	for _, item := range s.byID {
		result = append(result, item)
	}
	return result, nil
}
func (s *adminProviderStore) ListEnabled(ctx context.Context, app, method string) ([]identitydomain.AuthProvider, error) {
	return s.List(ctx, app, method)
}

func TestAuthProviderAdminAPI(t *testing.T) {
	now := time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC)
	store := &adminProviderStore{byID: map[string]identitydomain.AuthProvider{}}
	providerService, err := identityservice.NewAuthProviderService(identityservice.AuthProviderOptions{
		Providers: store, Audit: &identityAdminNoopAudit{}, Clock: clock.Fixed{At: now},
	})
	if err != nil {
		t.Fatal(err)
	}
	provider, err := providerService.Create(context.Background(), identityservice.AuthProviderCreateInput{
		Key: "wechat-web", Method: "wechat", Driver: "wechat",
	}, "admin-1")
	if err != nil {
		t.Fatal(err)
	}
	api := &API{
		Providers: providerService, Tokens: identityInterfaceTokens{token: identityInterfaceAdminToken()},
		Authz: &identityInterfacePermission{},
	}
	create := identityInterfaceInvocation(http.MethodPost, "/v1/admin/auth-providers",
		`{"key":"sms-main","method":"sms","driver":"sms"}`, nil, "token")
	reply, err := api.AdminAuthProvidersCollection(context.Background(), create)
	if status := identityInterfaceStatus(t, reply, err); status != http.StatusOK {
		t.Fatalf("create provider status = %d", status)
	}
	list := identityInterfaceInvocation(http.MethodGet, "/v1/admin/auth-providers", "", nil, "token")
	reply, err = api.AdminAuthProvidersCollection(context.Background(), list)
	if status := identityInterfaceStatus(t, reply, err); status != http.StatusOK {
		t.Fatalf("list provider status = %d", status)
	}
	get := identityInterfaceInvocation(http.MethodGet, "/v1/admin/auth-providers/"+provider.ID, "", map[string]string{"provider_id": provider.ID}, "token")
	reply, err = api.AdminAuthProviderItem(context.Background(), get)
	if status := identityInterfaceStatus(t, reply, err); status != http.StatusOK {
		t.Fatalf("get provider status = %d", status)
	}
	patch := identityInterfaceInvocation(http.MethodPatch, "/v1/admin/auth-providers/"+provider.ID,
		`{"enabled":false}`, map[string]string{"provider_id": provider.ID}, "token")
	reply, err = api.AdminAuthProviderItem(context.Background(), patch)
	if status := identityInterfaceStatus(t, reply, err); status != http.StatusOK {
		t.Fatalf("patch provider status = %d", status)
	}
}

type identityAdminNoopAudit struct{}

func (identityAdminNoopAudit) Record(context.Context, auditdomain.AuditEvent) error { return nil }
