// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Application request read-side DTO
// +----------------------------------------------------------------------
package service

import (
	"encoding/json"
	"time"

	"github.com/darkerjoe/lioniam/application/domain"
)

// ApplicationRequestDTO is the read-side transport DTO for application requests.
type ApplicationRequestDTO struct {
	ID                     string          `json:"id"`
	ApplicantUserID        string          `json:"applicant_user_id"`
	Name                   string          `json:"name"`
	Slug                   string          `json:"slug"`
	RedirectURIs           []string        `json:"redirect_uris"`
	PostLogoutRedirectURIs []string        `json:"post_logout_redirect_uris"`
	AllowedGrantTypes      []string        `json:"allowed_grant_types"`
	AllowedScopes          []string        `json:"allowed_scopes"`
	PermissionCatalog      json.RawMessage `json:"permission_catalog"`
	Status                 string          `json:"status"`
	ReviewerUserID         *string         `json:"reviewer_user_id"`
	ReviewedAt             *time.Time      `json:"reviewed_at"`
	RejectReason           *string         `json:"reject_reason"`
	CreatedAppID           *string         `json:"created_app_id"`
	CreatedAt              time.Time       `json:"created_at"`
	UpdatedAt              time.Time       `json:"updated_at"`
}

// ApplicationRequestDTOFrom maps a domain request to the read-side DTO.
func ApplicationRequestDTOFrom(request domain.ApplicationRequest) ApplicationRequestDTO {
	catalog, err := json.Marshal(request.PermissionCatalog())
	if err != nil {
		catalog = []byte(`{}`)
	}
	return ApplicationRequestDTO{
		ID: request.ID(), ApplicantUserID: request.ApplicantUserID(), Name: request.Name(), Slug: request.Slug(),
		RedirectURIs: request.RedirectURIs(), PostLogoutRedirectURIs: request.PostLogoutRedirectURIs(),
		AllowedGrantTypes: request.AllowedGrantTypes(), AllowedScopes: request.AllowedScopes(),
		PermissionCatalog: catalog, Status: string(request.Status()),
		ReviewerUserID: optionalString(request.ReviewerUserID()), ReviewedAt: request.ReviewedAt(),
		RejectReason: optionalString(request.RejectReason()), CreatedAppID: optionalString(request.CreatedAppID()),
		CreatedAt: request.CreatedAt(), UpdatedAt: request.UpdatedAt(),
	}
}
