// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: identity/interfaces auth provider 管理 API
// +----------------------------------------------------------------------
package interfaces

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/darkerjoe/liongo/core"
	identitydomain "github.com/darkerjoe/lioniam/identity/domain"
	identityservice "github.com/darkerjoe/lioniam/identity/service"
	"github.com/darkerjoe/lioniam/platform/response"
)

type authProviderCreateBody struct {
	Key           string            `json:"key"`
	Method        string            `json:"method"`
	Driver        string            `json:"driver"`
	Channel       string            `json:"channel"`
	ApplicationID string            `json:"application_id"`
	IdentitySpace string            `json:"identity_space"`
	Config        json.RawMessage   `json:"config"`
	SecretRefs    map[string]string `json:"secret_refs"`
	Enabled       *bool             `json:"enabled"`
}

type authProviderUpdateBody struct {
	Key           *string           `json:"key"`
	Method        *string           `json:"method"`
	Driver        *string           `json:"driver"`
	Channel       *string           `json:"channel"`
	ApplicationID *string           `json:"application_id"`
	IdentitySpace *string           `json:"identity_space"`
	Config        json.RawMessage   `json:"config"`
	SecretRefs    map[string]string `json:"secret_refs"`
	Enabled       *bool             `json:"enabled"`
}

func (a *API) AdminAuthProvidersCollection(ctx context.Context, invocation core.Invocation) (core.Reply, error) {
	if a.Providers == nil || a.Tokens == nil || a.Authz == nil {
		return response.Fail(http.StatusServiceUnavailable, 50300, "authentication provider service unavailable"), nil
	}
	r, err := rawRequest(invocation)
	if err != nil {
		return response.Fail(http.StatusBadRequest, 40000, err.Error()), nil
	}
	access, err := a.authenticateAdmin(ctx, r)
	if err != nil {
		return a.fail(err), nil
	}
	if err := a.Authz.CheckPlatformAdmin(ctx, access.SubjectID); err != nil {
		return a.fail(err), nil
	}
	switch r.Method {
	case http.MethodGet:
		providers, err := a.Providers.List(ctx, r.URL.Query().Get("application_id"), r.URL.Query().Get("method"))
		if err != nil {
			return a.fail(err), nil
		}
		items := make([]map[string]any, 0, len(providers))
		for _, provider := range providers {
			items = append(items, authProviderResponse(provider))
		}
		return response.OK(map[string]any{"items": items}), nil
	case http.MethodPost:
		var body authProviderCreateBody
		if err := decodeRequiredJSON(r, &body); err != nil {
			return response.Fail(http.StatusBadRequest, 40000, "invalid request body"), nil
		}
		provider, err := a.Providers.Create(ctx, identityservice.AuthProviderCreateInput{
			Key: body.Key, Method: body.Method, Driver: body.Driver, Channel: body.Channel,
			ApplicationID: body.ApplicationID, IdentitySpace: body.IdentitySpace, Config: body.Config,
			SecretRefs: body.SecretRefs, Enabled: body.Enabled,
		}, access.SubjectID)
		if err != nil {
			return a.fail(err), nil
		}
		return response.OK(authProviderResponse(provider)), nil
	default:
		return response.Fail(http.StatusMethodNotAllowed, 40500, "method not allowed"), nil
	}
}

func (a *API) AdminAuthProviderItem(ctx context.Context, invocation core.Invocation) (core.Reply, error) {
	if a.Providers == nil || a.Tokens == nil || a.Authz == nil {
		return response.Fail(http.StatusServiceUnavailable, 50300, "authentication provider service unavailable"), nil
	}
	r, err := rawRequest(invocation)
	if err != nil {
		return response.Fail(http.StatusBadRequest, 40000, err.Error()), nil
	}
	access, err := a.authenticateAdmin(ctx, r)
	if err != nil {
		return a.fail(err), nil
	}
	if err := a.Authz.CheckPlatformAdmin(ctx, access.SubjectID); err != nil {
		return a.fail(err), nil
	}
	providerID := pathParam(invocation, "provider_id")
	switch r.Method {
	case http.MethodGet:
		provider, err := a.Providers.Get(ctx, providerID)
		if err != nil {
			return a.fail(err), nil
		}
		return response.OK(authProviderResponse(provider)), nil
	case http.MethodPatch:
		var body authProviderUpdateBody
		if err := decodeRequiredJSON(r, &body); err != nil {
			return response.Fail(http.StatusBadRequest, 40000, "invalid request body"), nil
		}
		provider, err := a.Providers.Update(ctx, providerID, identityservice.AuthProviderUpdateInput{
			Key: body.Key, Method: body.Method, Driver: body.Driver, Channel: body.Channel,
			ApplicationID: body.ApplicationID, IdentitySpace: body.IdentitySpace, Config: body.Config,
			SecretRefs: body.SecretRefs, Enabled: body.Enabled,
		}, access.SubjectID)
		if err != nil {
			return a.fail(err), nil
		}
		return response.OK(authProviderResponse(provider)), nil
	default:
		return response.Fail(http.StatusMethodNotAllowed, 40500, "method not allowed"), nil
	}
}

func authProviderResponse(provider identitydomain.AuthProvider) map[string]any {
	config := provider.Config
	if len(config) == 0 {
		config = []byte(`{}`)
	}
	secretRefs := provider.SecretRefs
	if len(secretRefs) == 0 {
		secretRefs = []byte(`{}`)
	}
	return map[string]any{
		"id": provider.ID, "key": provider.Key, "method": provider.Method, "driver": provider.Driver,
		"channel": provider.Channel, "application_id": provider.ApplicationID, "identity_space": provider.IdentitySpace,
		"config": json.RawMessage(config), "secret_refs": json.RawMessage(secretRefs), "enabled": provider.Enabled,
		"created_at": provider.CreatedAt, "updated_at": provider.UpdatedAt,
	}
}
