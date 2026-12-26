// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Platform admin read-side DTO
// +----------------------------------------------------------------------
package service

import (
	"time"

	"github.com/darkerjoe/lioniam/authz/domain"
)

// PlatformAdminDTO is the read-side transport DTO for platform administrators.
type PlatformAdminDTO struct {
	UserID          string    `json:"user_id"`
	GrantedByUserID *string   `json:"granted_by_user_id"`
	CreatedAt       time.Time `json:"created_at"`
	DisplayName     string    `json:"display_name"`
	Email           string    `json:"email"`
}

// PlatformAdminDTOFrom maps a domain platform admin to the read-side DTO.
func PlatformAdminDTOFrom(admin domain.PlatformAdmin) PlatformAdminDTO {
	var grantedBy *string
	if admin.GrantedByUserID != "" {
		copy := admin.GrantedByUserID
		grantedBy = &copy
	}
	return PlatformAdminDTO{
		UserID: admin.UserID, GrantedByUserID: grantedBy, CreatedAt: admin.CreatedAt,
		DisplayName: admin.DisplayName, Email: admin.Email,
	}
}
