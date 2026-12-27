// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Role binding read-side DAO adapter for Liongo DDD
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

type roleBindingReader interface {
	FindBindingByID(ctx context.Context, bindingID string) (authzdomain.RoleBinding, error)
	ListBindings(ctx context.Context, tenantID, subjectID, roleID string, limit, offset int) ([]authzdomain.RoleBinding, int64, error)
}

// RoleBindingDAO exposes role bindings through Liongo's ReadDAO contract.
type RoleBindingDAO struct {
	reader roleBindingReader
}

func NewRoleBindingDAO(reader roleBindingReader) *RoleBindingDAO {
	return &RoleBindingDAO{reader: reader}
}

var _ dao.ReadDAO[authzservice.RoleBindingDTO] = (*RoleBindingDAO)(nil)

func (d *RoleBindingDAO) Find(ctx context.Context, id string) (authzservice.RoleBindingDTO, error) {
	if d == nil || d.reader == nil {
		return authzservice.RoleBindingDTO{}, errors.New("role binding dao: reader is missing")
	}
	binding, err := d.reader.FindBindingByID(ctx, id)
	if err != nil {
		if errors.Is(err, authzdomain.ErrNotFound) {
			return authzservice.RoleBindingDTO{}, dao.ErrNotFound
		}
		return authzservice.RoleBindingDTO{}, err
	}
	return authzservice.RoleBindingDTOFrom(binding), nil
}

func (d *RoleBindingDAO) List(ctx context.Context, query dao.Query) (dto.PageResult[authzservice.RoleBindingDTO], error) {
	if d == nil || d.reader == nil {
		return dto.PageResult[authzservice.RoleBindingDTO]{}, errors.New("role binding dao: reader is missing")
	}
	page := query.Page.Normalize(20, 100)
	tenantID, _ := query.Filters["tenant_id"].(string)
	subjectID, _ := query.Filters["subject_id"].(string)
	roleID, _ := query.Filters["role_id"].(string)
	bindings, total, err := d.reader.ListBindings(ctx, tenantID, subjectID, roleID, page.Limit(), page.Offset())
	if err != nil {
		return dto.PageResult[authzservice.RoleBindingDTO]{}, err
	}
	items := make([]authzservice.RoleBindingDTO, 0, len(bindings))
	for _, binding := range bindings {
		items = append(items, authzservice.RoleBindingDTOFrom(binding))
	}
	return dto.PageResult[authzservice.RoleBindingDTO]{
		Items: items, Total: total, Page: page.Page, PageSize: page.PageSize,
	}, nil
}
