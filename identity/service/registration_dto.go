// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Registration request read-side DTO
// +----------------------------------------------------------------------
package service

import (
	"time"

	"github.com/darkerjoe/lioniam/identity/domain"
)

// RegistrationRequestDTO is the read-side transport DTO for registrations.
type RegistrationRequestDTO struct {
	ID                string     `json:"id"`
	Email             string     `json:"email"`
	DisplayName       string     `json:"display_name"`
	RequestedTenantID *string    `json:"requested_tenant_id"`
	SourceAppID       *string    `json:"source_app_id"`
	Status            string     `json:"status"`
	EmailVerifiedAt   *time.Time `json:"email_verified_at"`
	ReviewedByUserID  *string    `json:"reviewed_by_user_id"`
	ReviewedAt        *time.Time `json:"reviewed_at"`
	RejectReason      *string    `json:"reject_reason"`
	CreatedUserID     *string    `json:"created_user_id"`
	ExpiresAt         *time.Time `json:"expires_at"`
	CreatedAt         time.Time  `json:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at"`
}

// RegistrationDTOFrom maps a domain registration to the read-side DTO.
func RegistrationDTOFrom(request domain.RegistrationRequest) RegistrationRequestDTO {
	return RegistrationRequestDTO{
		ID: request.ID, Email: request.Email, DisplayName: request.DisplayName,
		RequestedTenantID: nullableString(request.RequestedTenantID), SourceAppID: nullableString(request.SourceAppID),
		Status: string(request.Status), EmailVerifiedAt: request.EmailVerifiedAt,
		ReviewedByUserID: nullableString(request.ReviewedByUserID), ReviewedAt: request.ReviewedAt,
		RejectReason: nullableString(request.RejectReason), CreatedUserID: nullableString(request.CreatedUserID),
		ExpiresAt: request.ExpiresAt, CreatedAt: request.CreatedAt, UpdatedAt: request.UpdatedAt,
	}
}
