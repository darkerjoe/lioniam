// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Tenant invitation read-side DTO
// +----------------------------------------------------------------------
package service

import (
	"time"

	"github.com/darkerjoe/lioniam/tenancy/domain"
)

// InvitationDTO is the read-side transport DTO for invitations.
type InvitationDTO struct {
	ID               string     `json:"id"`
	TenantID         string     `json:"tenant_id"`
	Email            string     `json:"email"`
	Status           string     `json:"status"`
	InvitedByUserID  *string    `json:"invited_by_user_id"`
	AcceptedByUserID *string    `json:"accepted_by_user_id"`
	RoleIDs          []string   `json:"role_ids"`
	ExpiresAt        time.Time  `json:"expires_at"`
	CreatedAt        time.Time  `json:"created_at"`
	AcceptedAt       *time.Time `json:"accepted_at"`
	RevokedAt        *time.Time `json:"revoked_at"`
}

// InvitationDTOFrom maps an invitation view to the read-side DTO.
func InvitationDTOFrom(view domain.InvitationView) InvitationDTO {
	roleIDs := view.RoleIDs
	if roleIDs == nil {
		roleIDs = []string{}
	}
	var invitedBy, acceptedBy *string
	if view.InvitedByUserID != "" {
		copy := view.InvitedByUserID
		invitedBy = &copy
	}
	if view.AcceptedByUserID != "" {
		copy := view.AcceptedByUserID
		acceptedBy = &copy
	}
	return InvitationDTO{
		ID: view.ID, TenantID: view.TenantID, Email: view.Email, Status: string(view.Status),
		InvitedByUserID: invitedBy, AcceptedByUserID: acceptedBy, RoleIDs: roleIDs,
		ExpiresAt: view.ExpiresAt, CreatedAt: view.CreatedAt, AcceptedAt: view.AcceptedAt, RevokedAt: view.RevokedAt,
	}
}
