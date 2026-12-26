// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Platform admin read-side DAO adapter for Liongo DDD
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

type platformAdminReader interface {
	FindByUserID(ctx context.Context, userID string) (authzdomain.PlatformAdmin, error)
	List(ctx context.Context, limit, offset int) ([]authzdomain.PlatformAdmin, int64, error)
}

// PlatformAdminDAO exposes platform admins through Liongo's ReadDAO contract.
type PlatformAdminDAO struct {
	reader platformAdminReader
}

func NewPlatformAdminDAO(reader platformAdminReader) *PlatformAdminDAO {
	return &PlatformAdminDAO{reader: reader}
}

var _ dao.ReadDAO[authzservice.PlatformAdminDTO] = (*PlatformAdminDAO)(nil)

func (d *PlatformAdminDAO) Find(ctx context.Context, id string) (authzservice.PlatformAdminDTO, error) {
	if d == nil || d.reader == nil {
		return authzservice.PlatformAdminDTO{}, errors.New("platform admin dao: reader is missing")
	}
	admin, err := d.reader.FindByUserID(ctx, id)
	if err != nil {
		if errors.Is(err, authzdomain.ErrNotFound) {
			return authzservice.PlatformAdminDTO{}, dao.ErrNotFound
		}
		return authzservice.PlatformAdminDTO{}, err
	}
	return authzservice.PlatformAdminDTOFrom(admin), nil
}

func (d *PlatformAdminDAO) List(ctx context.Context, query dao.Query) (dto.PageResult[authzservice.PlatformAdminDTO], error) {
	if d == nil || d.reader == nil {
		return dto.PageResult[authzservice.PlatformAdminDTO]{}, errors.New("platform admin dao: reader is missing")
	}
	page := query.Page.Normalize(20, 1000)
	admins, total, err := d.reader.List(ctx, page.Limit(), page.Offset())
	if err != nil {
		return dto.PageResult[authzservice.PlatformAdminDTO]{}, err
	}
	items := make([]authzservice.PlatformAdminDTO, 0, len(admins))
	for _, admin := range admins {
		items = append(items, authzservice.PlatformAdminDTOFrom(admin))
	}
	return dto.PageResult[authzservice.PlatformAdminDTO]{
		Items: items, Total: total, Page: page.Page, PageSize: page.PageSize,
	}, nil
}
