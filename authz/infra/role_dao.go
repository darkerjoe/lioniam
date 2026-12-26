// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Role read-side DAO adapter for Liongo DDD contracts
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

type roleReader interface {
	FindByID(ctx context.Context, roleID string) (authzdomain.Role, error)
	ListRoles(ctx context.Context, tenantID string, limit, offset int) ([]authzdomain.Role, int64, error)
}

// RoleDAO exposes roles through Liongo's ReadDAO contract.
type RoleDAO struct {
	reader roleReader
}

func NewRoleDAO(reader roleReader) *RoleDAO {
	return &RoleDAO{reader: reader}
}

var _ dao.ReadDAO[authzservice.RoleDTO] = (*RoleDAO)(nil)

func (d *RoleDAO) Find(ctx context.Context, id string) (authzservice.RoleDTO, error) {
	if d == nil || d.reader == nil {
		return authzservice.RoleDTO{}, errors.New("role dao: reader is missing")
	}
	role, err := d.reader.FindByID(ctx, id)
	if err != nil {
		if errors.Is(err, authzdomain.ErrNotFound) {
			return authzservice.RoleDTO{}, dao.ErrNotFound
		}
		return authzservice.RoleDTO{}, err
	}
	return authzservice.RoleDTOFrom(role), nil
}

func (d *RoleDAO) List(ctx context.Context, query dao.Query) (dto.PageResult[authzservice.RoleDTO], error) {
	if d == nil || d.reader == nil {
		return dto.PageResult[authzservice.RoleDTO]{}, errors.New("role dao: reader is missing")
	}
	page := query.Page.Normalize(20, 100)
	tenantID, _ := query.Filters["tenant_id"].(string)
	roles, total, err := d.reader.ListRoles(ctx, tenantID, page.Limit(), page.Offset())
	if err != nil {
		return dto.PageResult[authzservice.RoleDTO]{}, err
	}
	items := make([]authzservice.RoleDTO, 0, len(roles))
	for _, role := range roles {
		items = append(items, authzservice.RoleDTOFrom(role))
	}
	return dto.PageResult[authzservice.RoleDTO]{
		Items: items, Total: total, Page: page.Page, PageSize: page.PageSize,
	}, nil
}
