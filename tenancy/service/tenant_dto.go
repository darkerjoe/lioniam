// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Tenant read-side DTO
// +----------------------------------------------------------------------
package service

import (
	"time"

	"github.com/darkerjoe/lioniam/tenancy/domain"
)

// TenantDTO is the read-side transport DTO for tenants.
type TenantDTO struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Slug      string     `json:"slug"`
	Status    string     `json:"status"`
	CreatedAt time.Time  `json:"created_at"`
	UpdatedAt time.Time  `json:"updated_at"`
	DeletedAt *time.Time `json:"deleted_at"`
}

// TenantDTOFrom maps a domain tenant to the read-side DTO.
func TenantDTOFrom(tenant domain.Tenant) TenantDTO {
	return TenantDTO{
		ID: tenant.ID(), Name: tenant.Name(), Slug: tenant.Slug(), Status: string(tenant.Status()),
		CreatedAt: tenant.CreatedAt(), UpdatedAt: tenant.UpdatedAt(), DeletedAt: tenant.DeletedAt(),
	}
}
