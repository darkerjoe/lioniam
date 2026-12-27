// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Resource grant read-side DAO adapter for Liongo DDD
// +----------------------------------------------------------------------
package infra

import (
	"context"
	"errors"

	"github.com/darkerjoe/liongo/ddd/application/dto"
	"github.com/darkerjoe/liongo/ddd/infrastructure/dao"
	authzdomain "github.com/darkerjoe/lioniam/authz/domain"
	authzservice "github.com/darkerjoe/lioniam/authz/service"
)

type grantReader interface {
	FindGrantByID(ctx context.Context, grantID string) (authzdomain.ResourceGrant, error)
	ListGrants(ctx context.Context, filter authzdomain.GrantFilter) ([]authzdomain.ResourceGrant, error)
	CountGrants(ctx context.Context, filter authzdomain.GrantFilter) (int64, error)
}

// GrantDAO exposes resource grants through Liongo's ReadDAO contract.
type GrantDAO struct {
	reader grantReader
}

func NewGrantDAO(reader grantReader) *GrantDAO {
	return &GrantDAO{reader: reader}
}

var _ dao.ReadDAO[authzservice.ResourceGrantDTO] = (*GrantDAO)(nil)

func (d *GrantDAO) Find(ctx context.Context, id string) (authzservice.ResourceGrantDTO, error) {
	if d == nil || d.reader == nil {
		return authzservice.ResourceGrantDTO{}, errors.New("grant dao: reader is missing")
	}
	grant, err := d.reader.FindGrantByID(ctx, id)
	if err != nil {
		if errors.Is(err, authzdomain.ErrGrantNotFound) || errors.Is(err, authzdomain.ErrNotFound) {
			return authzservice.ResourceGrantDTO{}, dao.ErrNotFound
		}
		return authzservice.ResourceGrantDTO{}, err
	}
	return authzservice.ResourceGrantDTOFrom(grant), nil
}

func (d *GrantDAO) List(ctx context.Context, query dao.Query) (dto.PageResult[authzservice.ResourceGrantDTO], error) {
	if d == nil || d.reader == nil {
		return dto.PageResult[authzservice.ResourceGrantDTO]{}, errors.New("grant dao: reader is missing")
	}
	page := query.Page.Normalize(20, 100)
	tenantID, _ := query.Filters["tenant_id"].(string)
	filter := authzdomain.GrantFilter{TenantID: tenantID, Limit: page.Limit(), Offset: page.Offset()}
	grants, err := d.reader.ListGrants(ctx, filter)
	if err != nil {
		return dto.PageResult[authzservice.ResourceGrantDTO]{}, err
	}
	total, err := d.reader.CountGrants(ctx, filter)
	if err != nil {
		return dto.PageResult[authzservice.ResourceGrantDTO]{}, err
	}
	items := make([]authzservice.ResourceGrantDTO, 0, len(grants))
	for _, grant := range grants {
		items = append(items, authzservice.ResourceGrantDTOFrom(grant))
	}
	return dto.PageResult[authzservice.ResourceGrantDTO]{
		Items: items, Total: total, Page: page.Page, PageSize: page.PageSize,
	}, nil
}
