// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Application read-side DTO
// +----------------------------------------------------------------------
package service

import (
	"encoding/json"
	"time"

	"github.com/darkerjoe/lioniam/application/domain"
)

// ApplicationDTO is the read-side transport DTO for OAuth applications.
type ApplicationDTO struct {
	AppID                   string          `json:"app_id"`
	Slug                    string          `json:"slug"`
	Name                    string          `json:"name"`
	Status                  string          `json:"status"`
	IsSystem                bool            `json:"is_system"`
	ClientType              *string         `json:"client_type"`
	TokenEndpointAuthMethod *string         `json:"token_endpoint_auth_method"`
	AllowedGrantTypes       []string        `json:"allowed_grant_types"`
	RedirectURIs            []string        `json:"redirect_uris"`
	PostLogoutRedirectURIs  []string        `json:"post_logout_redirect_uris"`
	AllowedScopes           []string        `json:"allowed_scopes"`
	ClaimPolicy             json.RawMessage `json:"claim_policy"`
	Branding                json.RawMessage `json:"branding"`
	CreatedByUserID         *string         `json:"created_by_user_id"`
	CreatedAt               time.Time       `json:"created_at"`
	UpdatedAt               time.Time       `json:"updated_at"`
}

// ApplicationDTOFrom maps a domain application to the read-side DTO.
func ApplicationDTOFrom(app domain.Application) ApplicationDTO {
	claimPolicy, err := json.Marshal(app.ClaimPolicy())
	if err != nil {
		claimPolicy = []byte(`{}`)
	}
	branding, err := json.Marshal(app.Branding())
	if err != nil {
		branding = []byte(`{}`)
	}
	return ApplicationDTO{
		AppID: app.AppID(), Slug: app.Slug(), Name: app.Name(), Status: string(app.Status()),
		IsSystem: app.IsSystem(), ClientType: optionalString(string(app.ClientType())),
		TokenEndpointAuthMethod: optionalString(string(app.TokenEndpointAuthMethod())),
		AllowedGrantTypes:       app.AllowedGrantTypes(), RedirectURIs: app.RedirectURIs(),
		PostLogoutRedirectURIs: app.PostLogoutRedirectURIs(), AllowedScopes: app.AllowedScopes(),
		ClaimPolicy: claimPolicy, Branding: branding, CreatedByUserID: optionalString(app.CreatedByUserID()),
		CreatedAt: app.CreatedAt(), UpdatedAt: app.UpdatedAt(),
	}
}

func optionalString(value string) *string {
	if value == "" {
		return nil
	}
	copy := value
	return &copy
}
