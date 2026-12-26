// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Application request read-side DAO adapter for Liongo DDD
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

type applicationRequestReader interface {
	FindByID(ctx context.Context, requestID string) (applicationdomain.ApplicationRequest, error)
	List(ctx context.Context, status applicationdomain.RequestStatus, limit, offset int) ([]applicationdomain.ApplicationRequest, error)
	Count(ctx context.Context, status applicationdomain.RequestStatus) (int64, error)
}

// ApplicationRequestDAO exposes requests through Liongo's ReadDAO contract.
type ApplicationRequestDAO struct {
	reader applicationRequestReader
}

func NewApplicationRequestDAO(reader applicationRequestReader) *ApplicationRequestDAO {
	return &ApplicationRequestDAO{reader: reader}
}

var _ dao.ReadDAO[applicationservice.ApplicationRequestDTO] = (*ApplicationRequestDAO)(nil)

func (d *ApplicationRequestDAO) Find(ctx context.Context, id string) (applicationservice.ApplicationRequestDTO, error) {
	if d == nil || d.reader == nil {
		return applicationservice.ApplicationRequestDTO{}, errors.New("application request dao: reader is missing")
	}
	request, err := d.reader.FindByID(ctx, id)
	if err != nil {
		if errors.Is(err, applicationdomain.ErrRequestNotFound) || errors.Is(err, applicationdomain.ErrNotFound) {
			return applicationservice.ApplicationRequestDTO{}, dao.ErrNotFound
		}
		return applicationservice.ApplicationRequestDTO{}, err
	}
	return applicationservice.ApplicationRequestDTOFrom(request), nil
}

func (d *ApplicationRequestDAO) List(ctx context.Context, query dao.Query) (dto.PageResult[applicationservice.ApplicationRequestDTO], error) {
	if d == nil || d.reader == nil {
		return dto.PageResult[applicationservice.ApplicationRequestDTO]{}, errors.New("application request dao: reader is missing")
	}
	page := query.Page.Normalize(20, 100)
	status, _ := query.Filters["status"].(string)
	requests, err := d.reader.List(ctx, applicationdomain.RequestStatus(status), page.Limit(), page.Offset())
	if err != nil {
		return dto.PageResult[applicationservice.ApplicationRequestDTO]{}, err
	}
	total, err := d.reader.Count(ctx, applicationdomain.RequestStatus(status))
	if err != nil {
		return dto.PageResult[applicationservice.ApplicationRequestDTO]{}, err
	}
	items := make([]applicationservice.ApplicationRequestDTO, 0, len(requests))
	for _, request := range requests {
		items = append(items, applicationservice.ApplicationRequestDTOFrom(request))
	}
	return dto.PageResult[applicationservice.ApplicationRequestDTO]{
		Items: items, Total: total, Page: page.Page, PageSize: page.PageSize,
	}, nil
}
