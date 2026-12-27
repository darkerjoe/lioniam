// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Role binding read-side DTO
// +----------------------------------------------------------------------
package service

import (
	"time"

	"github.com/darkerjoe/lioniam/authz/domain"
)

// RoleBindingDTO is the read-side transport DTO for role bindings.
type RoleBindingDTO struct {
	ID              string    `json:"id"`
	TenantID        string    `json:"tenant_id"`
	SubjectType     string    `json:"subject_type"`
	SubjectID       string    `json:"subject_id"`
	RoleID          string    `json:"role_id"`
	GrantedByUserID *string   `json:"granted_by_user_id"`
	CreatedAt       time.Time `json:"created_at"`
}

// RoleBindingDTOFrom maps a domain binding to the read-side DTO.
func RoleBindingDTOFrom(binding domain.RoleBinding) RoleBindingDTO {
	var grantedBy *string
	if binding.GrantedByUserID != "" {
		copy := binding.GrantedByUserID
		grantedBy = &copy
	}
	return RoleBindingDTO{
		ID: binding.ID, TenantID: binding.TenantID, SubjectType: binding.SubjectType,
		SubjectID: binding.SubjectID, RoleID: binding.RoleID,
		GrantedByUserID: grantedBy, CreatedAt: binding.CreatedAt,
	}
}
