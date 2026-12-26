// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Application query contracts for Liongo CQRS/ReadDAO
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

// ListApplicationsQuery reads OAuth applications through the read-side DAO.
type ListApplicationsQuery struct {
	Status string
	Limit  int
	Offset int
}

func (ListApplicationsQuery) QueryName() string { return "application.applications.list" }

// ListApplicationsResult is the application list result DTO.
type ListApplicationsResult = dto.PageResult[ApplicationDTO]

var _ query.Query = ListApplicationsQuery{}

// ApplicationQuery is the read-side application use case.
type ApplicationQuery struct {
	reader dao.ReadDAO[ApplicationDTO]
}

func NewApplicationQuery(reader dao.ReadDAO[ApplicationDTO]) (*ApplicationQuery, error) {
	if reader == nil {
		return nil, fmt.Errorf("application query service: read DAO is required")
	}
	return &ApplicationQuery{reader: reader}, nil
}

func (q *ApplicationQuery) List(ctx context.Context, filter ListApplicationsQuery) (ListApplicationsResult, error) {
	status := strings.TrimSpace(filter.Status)
	if status != "" && status != string(domain.StatusActive) && status != string(domain.StatusDisabled) {
		return ListApplicationsResult{}, fmt.Errorf("invalid application status %q", filter.Status)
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
