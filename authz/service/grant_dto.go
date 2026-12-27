// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Resource grant read-side DTO
// +----------------------------------------------------------------------
package service

import (
	"time"

	"github.com/darkerjoe/lioniam/authz/domain"
)

// ResourceGrantDTO is the read-side transport DTO for resource grants.
type ResourceGrantDTO struct {
	ID              string     `json:"id"`
	TenantID        string     `json:"tenant_id"`
	ResourceType    string     `json:"resource_type"`
	ResourceID      string     `json:"resource_id"`
	SubjectType     string     `json:"subject_type"`
	SubjectID       string     `json:"subject_id"`
	PermissionKey   string     `json:"permission_key"`
	GrantedByUserID *string    `json:"granted_by_user_id"`
	ExpiresAt       *time.Time `json:"expires_at"`
	CreatedAt       time.Time  `json:"created_at"`
}

// ResourceGrantDTOFrom maps a domain grant to the read-side DTO.
func ResourceGrantDTOFrom(grant domain.ResourceGrant) ResourceGrantDTO {
	var grantedBy *string
	if grant.GrantedByUserID != "" {
		copy := grant.GrantedByUserID
		grantedBy = &copy
	}
	return ResourceGrantDTO{
		ID: grant.ID, TenantID: grant.TenantID, ResourceType: grant.ResourceType,
		ResourceID: grant.ResourceID, SubjectType: grant.SubjectType, SubjectID: grant.SubjectID,
		PermissionKey: grant.PermissionKey, GrantedByUserID: grantedBy,
		ExpiresAt: grant.ExpiresAt, CreatedAt: grant.CreatedAt,
	}
}
