// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Application event history query contracts for Liongo CQRS
// +----------------------------------------------------------------------
package service

import (
	"context"
	"fmt"
	"strings"

	"github.com/darkerjoe/liongo/ddd/application/dto"
	"github.com/darkerjoe/liongo/ddd/application/query"
	"github.com/darkerjoe/liongo/ddd/infrastructure/dao"
)

// ListApplicationEventsQuery reads projected application events through a DAO.
type ListApplicationEventsQuery struct {
	AppID     string
	EventType string
	Limit     int
	Offset    int
}

func (ListApplicationEventsQuery) QueryName() string { return "application.events.list" }

// ListApplicationEventsResult is the application event list result DTO.
type ListApplicationEventsResult = dto.PageResult[ApplicationEventDTO]

var _ query.Query = ListApplicationEventsQuery{}

// ApplicationEventQuery is the read-side application event history use case.
type ApplicationEventQuery struct {
	reader dao.ReadDAO[ApplicationEventDTO]
}

func NewApplicationEventQuery(reader dao.ReadDAO[ApplicationEventDTO]) (*ApplicationEventQuery, error) {
	if reader == nil {
		return nil, fmt.Errorf("application event query service: read DAO is required")
	}
	return &ApplicationEventQuery{reader: reader}, nil
}

func (q *ApplicationEventQuery) List(ctx context.Context, filter ListApplicationEventsQuery) (ListApplicationEventsResult, error) {
	limit := filter.Limit
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}
	page := offset/limit + 1
	return q.reader.List(ctx, dao.Query{
		Filters: map[string]any{
			"aggregate_type": "application", "aggregate_id": filter.AppID,
			"event_type": strings.TrimSpace(filter.EventType),
		},
		Page: dto.PageRequest{Page: page, PageSize: limit},
	})
}
