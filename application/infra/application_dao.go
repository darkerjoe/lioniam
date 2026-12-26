// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Application read-side DAO adapter for Liongo DDD contracts
// +----------------------------------------------------------------------
package infra

import (
	"context"
	"errors"

	"github.com/darkerjoe/liongo/ddd/application/dto"
	"github.com/darkerjoe/liongo/ddd/infrastructure/dao"
	applicationdomain "github.com/darkerjoe/lioniam/application/domain"
	applicationservice "github.com/darkerjoe/lioniam/application/service"
)

type applicationReader interface {
	FindByID(ctx context.Context, appID string) (applicationdomain.Application, error)
	List(ctx context.Context, status applicationdomain.Status, limit, offset int) ([]applicationdomain.Application, error)
	Count(ctx context.Context, status applicationdomain.Status) (int64, error)
}

// ApplicationDAO exposes applications through Liongo's ReadDAO contract.
type ApplicationDAO struct {
	reader applicationReader
}

func NewApplicationDAO(reader applicationReader) *ApplicationDAO {
	return &ApplicationDAO{reader: reader}
}

var _ dao.ReadDAO[applicationservice.ApplicationDTO] = (*ApplicationDAO)(nil)

func (d *ApplicationDAO) Find(ctx context.Context, id string) (applicationservice.ApplicationDTO, error) {
	if d == nil || d.reader == nil {
		return applicationservice.ApplicationDTO{}, errors.New("application dao: reader is missing")
	}
	app, err := d.reader.FindByID(ctx, id)
	if err != nil {
		if errors.Is(err, applicationdomain.ErrNotFound) {
			return applicationservice.ApplicationDTO{}, dao.ErrNotFound
		}
		return applicationservice.ApplicationDTO{}, err
	}
	return applicationservice.ApplicationDTOFrom(app), nil
}

func (d *ApplicationDAO) List(ctx context.Context, query dao.Query) (dto.PageResult[applicationservice.ApplicationDTO], error) {
	if d == nil || d.reader == nil {
		return dto.PageResult[applicationservice.ApplicationDTO]{}, errors.New("application dao: reader is missing")
	}
	page := query.Page.Normalize(20, 100)
	status, _ := query.Filters["status"].(string)
	apps, err := d.reader.List(ctx, applicationdomain.Status(status), page.Limit(), page.Offset())
	if err != nil {
		return dto.PageResult[applicationservice.ApplicationDTO]{}, err
	}
	total, err := d.reader.Count(ctx, applicationdomain.Status(status))
	if err != nil {
		return dto.PageResult[applicationservice.ApplicationDTO]{}, err
	}
	items := make([]applicationservice.ApplicationDTO, 0, len(apps))
	for _, app := range apps {
		items = append(items, applicationservice.ApplicationDTOFrom(app))
	}
	return dto.PageResult[applicationservice.ApplicationDTO]{
		Items: items, Total: total, Page: page.Page, PageSize: page.PageSize,
	}, nil
}
