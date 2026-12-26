// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Role read-side DTO
// +----------------------------------------------------------------------
package service

import (
	"time"

	"github.com/darkerjoe/lioniam/authz/domain"
)

// RoleDTO is the read-side transport DTO for roles.
type RoleDTO struct {
	ID            string    `json:"id"`
	TenantID      string    `json:"tenant_id"`
	Code          string    `json:"code"`
	Name          string    `json:"name"`
	Description   string    `json:"description"`
	IsSystem      bool      `json:"is_system"`
	PermissionIDs []string  `json:"permission_ids"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// RoleDTOFrom maps a domain role to the read-side DTO.
func RoleDTOFrom(role domain.Role) RoleDTO {
	permissionIDs := role.PermissionIDs
	if permissionIDs == nil {
		permissionIDs = []string{}
	}
	return RoleDTO{
		ID: role.ID, TenantID: role.TenantID, Code: role.Code, Name: role.Name,
		Description: role.Description, IsSystem: role.IsSystem, PermissionIDs: permissionIDs,
		CreatedAt: role.CreatedAt, UpdatedAt: role.UpdatedAt,
	}
}
