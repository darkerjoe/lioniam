// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Tenant read-side DAO adapter for Liongo DDD contracts
// +----------------------------------------------------------------------
package infra

import (
	"context"
	"errors"

	"github.com/darkerjoe/liongo/ddd/application/dto"
	"github.com/darkerjoe/liongo/ddd/infrastructure/dao"
	tenancydomain "github.com/darkerjoe/lioniam/tenancy/domain"
	tenancyservice "github.com/darkerjoe/lioniam/tenancy/service"
)

type tenantReader interface {
	FindByID(ctx context.Context, id string) (tenancydomain.Tenant, error)
	List(ctx context.Context, status string, limit, offset int) ([]tenancydomain.Tenant, int64, error)
}

// TenantDAO exposes tenant reads through Liongo's ReadDAO contract.
type TenantDAO struct {
	reader tenantReader
}

func NewTenantDAO(reader tenantReader) *TenantDAO {
	return &TenantDAO{reader: reader}
}

var _ dao.ReadDAO[tenancyservice.TenantDTO] = (*TenantDAO)(nil)

func (d *TenantDAO) Find(ctx context.Context, id string) (tenancyservice.TenantDTO, error) {
	if d == nil || d.reader == nil {
		return tenancyservice.TenantDTO{}, errors.New("tenant dao: reader is missing")
	}
	tenant, err := d.reader.FindByID(ctx, id)
	if err != nil {
		if errors.Is(err, tenancydomain.ErrNotFound) {
			return tenancyservice.TenantDTO{}, dao.ErrNotFound
		}
		return tenancyservice.TenantDTO{}, err
	}
	return tenancyservice.TenantDTOFrom(tenant), nil
}

func (d *TenantDAO) List(ctx context.Context, query dao.Query) (dto.PageResult[tenancyservice.TenantDTO], error) {
	if d == nil || d.reader == nil {
		return dto.PageResult[tenancyservice.TenantDTO]{}, errors.New("tenant dao: reader is missing")
	}
	page := query.Page.Normalize(20, 100)
	status := ""
	if value, ok := query.Filters["status"].(string); ok {
		status = value
	}
	tenants, total, err := d.reader.List(ctx, status, page.Limit(), page.Offset())
	if err != nil {
		return dto.PageResult[tenancyservice.TenantDTO]{}, err
	}
	items := make([]tenancyservice.TenantDTO, 0, len(tenants))
	for _, tenant := range tenants {
		items = append(items, tenancyservice.TenantDTOFrom(tenant))
	}
	return dto.PageResult[tenancyservice.TenantDTO]{
		Items: items, Total: total, Page: page.Page, PageSize: page.PageSize,
	}, nil
}
