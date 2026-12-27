// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Application event history read-side DAO for Liongo DDD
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

type applicationEventReader interface {
	FindByID(ctx context.Context, eventID string) (applicationdomain.EventHistoryRecord, error)
	List(ctx context.Context, aggregateType, aggregateID, eventType string, limit, offset int) ([]applicationdomain.EventHistoryRecord, int64, error)
}

// ApplicationEventDAO exposes event history through Liongo's ReadDAO contract.
type ApplicationEventDAO struct {
	reader applicationEventReader
}

func NewApplicationEventDAO(reader applicationEventReader) *ApplicationEventDAO {
	return &ApplicationEventDAO{reader: reader}
}

var _ dao.ReadDAO[applicationservice.ApplicationEventDTO] = (*ApplicationEventDAO)(nil)

func (d *ApplicationEventDAO) Find(ctx context.Context, id string) (applicationservice.ApplicationEventDTO, error) {
	if d == nil || d.reader == nil {
		return applicationservice.ApplicationEventDTO{}, errors.New("application event dao: reader is missing")
	}
	event, err := d.reader.FindByID(ctx, id)
	if err != nil {
		if errors.Is(err, applicationdomain.ErrNotFound) {
			return applicationservice.ApplicationEventDTO{}, dao.ErrNotFound
		}
		return applicationservice.ApplicationEventDTO{}, err
	}
	return applicationEventDTO(event), nil
}

func (d *ApplicationEventDAO) List(ctx context.Context, query dao.Query) (dto.PageResult[applicationservice.ApplicationEventDTO], error) {
	if d == nil || d.reader == nil {
		return dto.PageResult[applicationservice.ApplicationEventDTO]{}, errors.New("application event dao: reader is missing")
	}
	page := query.Page.Normalize(20, 100)
	aggregateType, _ := query.Filters["aggregate_type"].(string)
	aggregateID, _ := query.Filters["aggregate_id"].(string)
	eventType, _ := query.Filters["event_type"].(string)
	events, total, err := d.reader.List(ctx, aggregateType, aggregateID, eventType, page.Limit(), page.Offset())
	if err != nil {
		return dto.PageResult[applicationservice.ApplicationEventDTO]{}, err
	}
	items := make([]applicationservice.ApplicationEventDTO, 0, len(events))
	for _, event := range events {
		items = append(items, applicationEventDTO(event))
	}
	return dto.PageResult[applicationservice.ApplicationEventDTO]{
		Items: items, Total: total, Page: page.Page, PageSize: page.PageSize,
	}, nil
}

func applicationEventDTO(event applicationdomain.EventHistoryRecord) applicationservice.ApplicationEventDTO {
	dto := applicationservice.ApplicationEventDTO{EventHistoryDTO: applicationservice.EventHistoryDTOFrom(event)}
	if event.AggregateType == "application" {
		dto.AppID = event.AggregateID
	}
	return dto
}
