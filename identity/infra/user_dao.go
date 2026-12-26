// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: User read-side DAO adapter for Liongo DDD contracts
// +----------------------------------------------------------------------
package infra

import (
	"context"
	"errors"

	"github.com/darkerjoe/liongo/ddd/application/dto"
	"github.com/darkerjoe/liongo/ddd/infrastructure/dao"
	identitydomain "github.com/darkerjoe/lioniam/identity/domain"
	identityservice "github.com/darkerjoe/lioniam/identity/service"
)

type userReader interface {
	FindByID(ctx context.Context, id string) (identitydomain.User, error)
	List(ctx context.Context, query, status string, limit, offset int) ([]identitydomain.User, int64, error)
}

// UserDAO exposes users through Liongo's ReadDAO contract.
type UserDAO struct {
	reader userReader
}

func NewUserDAO(reader userReader) *UserDAO {
	return &UserDAO{reader: reader}
}

var _ dao.ReadDAO[identityservice.UserDTO] = (*UserDAO)(nil)

func (d *UserDAO) Find(ctx context.Context, id string) (identityservice.UserDTO, error) {
	if d == nil || d.reader == nil {
		return identityservice.UserDTO{}, errors.New("user dao: reader is missing")
	}
	user, err := d.reader.FindByID(ctx, id)
	if err != nil {
		if errors.Is(err, identitydomain.ErrNotFound) {
			return identityservice.UserDTO{}, dao.ErrNotFound
		}
		return identityservice.UserDTO{}, err
	}
	return identityservice.UserDTOFrom(user), nil
}

func (d *UserDAO) List(ctx context.Context, query dao.Query) (dto.PageResult[identityservice.UserDTO], error) {
	if d == nil || d.reader == nil {
		return dto.PageResult[identityservice.UserDTO]{}, errors.New("user dao: reader is missing")
	}
	page := query.Page.Normalize(20, 100)
	search, _ := query.Filters["search"].(string)
	status, _ := query.Filters["status"].(string)
	users, total, err := d.reader.List(ctx, search, status, page.Limit(), page.Offset())
	if err != nil {
		return dto.PageResult[identityservice.UserDTO]{}, err
	}
	items := make([]identityservice.UserDTO, 0, len(users))
	for _, user := range users {
		items = append(items, identityservice.UserDTOFrom(user))
	}
	return dto.PageResult[identityservice.UserDTO]{
		Items: items, Total: total, Page: page.Page, PageSize: page.PageSize,
	}, nil
}
