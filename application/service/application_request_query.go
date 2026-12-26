// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Application request query contracts for Liongo CQRS/ReadDAO
// +----------------------------------------------------------------------
package service

import (
	"context"
	"fmt"
	"strings"

	"github.com/darkerjoe/liongo/ddd/application/dto"
	"github.com/darkerjoe/liongo/ddd/application/query"
	"github.com/darkerjoe/liongo/ddd/infrastructure/dao"
	"github.com/darkerjoe/lioniam/application/domain"
)

// ListApplicationRequestsQuery reads application requests through the DAO.
type ListApplicationRequestsQuery struct {
	Status string
	Limit  int
	Offset int
}

func (ListApplicationRequestsQuery) QueryName() string { return "application.requests.list" }

// ListApplicationRequestsResult is the request list result DTO.
type ListApplicationRequestsResult = dto.PageResult[ApplicationRequestDTO]

var _ query.Query = ListApplicationRequestsQuery{}

// ApplicationRequestQuery is the read-side application request use case.
type ApplicationRequestQuery struct {
	reader dao.ReadDAO[ApplicationRequestDTO]
}

func NewApplicationRequestQuery(reader dao.ReadDAO[ApplicationRequestDTO]) (*ApplicationRequestQuery, error) {
	if reader == nil {
		return nil, fmt.Errorf("application request query service: read DAO is required")
	}
	return &ApplicationRequestQuery{reader: reader}, nil
}

func (q *ApplicationRequestQuery) List(ctx context.Context, filter ListApplicationRequestsQuery) (ListApplicationRequestsResult, error) {
	status := strings.TrimSpace(filter.Status)
	switch status {
	case "", string(domain.RequestPendingReview), string(domain.RequestApproved),
		string(domain.RequestRejected), string(domain.RequestCancelled):
	default:
		return ListApplicationRequestsResult{}, fmt.Errorf("invalid application request status %q", filter.Status)
	}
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
		Filters: map[string]any{"status": status},
		Page:    dto.PageRequest{Page: page, PageSize: limit},
	})
}
