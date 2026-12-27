// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Tenant member read-side DTO
// +----------------------------------------------------------------------
package service

import (
	"time"

	"github.com/darkerjoe/lioniam/tenancy/domain"
)

// MemberUserDTO is the embedded user summary for a member read model.
type MemberUserDTO struct {
	ID          string `json:"id"`
	Email       string `json:"email"`
	DisplayName string `json:"display_name"`
	Status      string `json:"status"`
}

// MemberDTO is the read-side transport DTO for tenant members.
type MemberDTO struct {
	ID        string        `json:"id"`
	TenantID  string        `json:"tenant_id"`
	UserID    string        `json:"user_id"`
	User      MemberUserDTO `json:"user"`
	Status    string        `json:"status"`
	IsHome    bool          `json:"is_home"`
	JoinedAt  *time.Time    `json:"joined_at"`
	CreatedAt time.Time     `json:"created_at"`
	UpdatedAt time.Time     `json:"updated_at"`
}

// MemberDTOFrom maps a domain member view to the read-side DTO.
func MemberDTOFrom(view domain.MemberView) MemberDTO {
	return MemberDTO{
		ID: view.ID, TenantID: view.TenantID, UserID: view.UserID,
		User: MemberUserDTO{
			ID: view.User.ID, Email: view.User.Email, DisplayName: view.User.DisplayName, Status: view.User.Status,
		},
		Status: string(view.Status), IsHome: view.IsHome, JoinedAt: view.JoinedAt,
		CreatedAt: view.CreatedAt, UpdatedAt: view.UpdatedAt,
	}
}
