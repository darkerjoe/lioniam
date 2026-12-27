// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Resource grant query contracts for Liongo CQRS/ReadDAO
// +----------------------------------------------------------------------
package service

import (
	"context"
	"fmt"

	"github.com/darkerjoe/liongo/ddd/application/dto"
	"github.com/darkerjoe/liongo/ddd/application/query"
	"github.com/darkerjoe/liongo/ddd/infrastructure/dao"
)

// ListAdminGrantsQuery reads resource grants through the read-side DAO.
type ListAdminGrantsQuery struct {
	TenantID string
	Limit    int
	Offset   int
}

func (ListAdminGrantsQuery) QueryName() string { return "authz.grants.list" }

// ListAdminGrantsResult is the resource grant list result DTO.
type ListAdminGrantsResult = dto.PageResult[ResourceGrantDTO]

var _ query.Query = ListAdminGrantsQuery{}

// GrantQuery is the read-side resource grant use case.
type GrantQuery struct {
	reader dao.ReadDAO[ResourceGrantDTO]
}

func NewGrantQuery(reader dao.ReadDAO[ResourceGrantDTO]) (*GrantQuery, error) {
	if reader == nil {
		return nil, fmt.Errorf("grant query service: read DAO is required")
	}
	return &GrantQuery{reader: reader}, nil
}

func (q *GrantQuery) List(ctx context.Context, filter ListAdminGrantsQuery) (ListAdminGrantsResult, error) {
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
		Filters: map[string]any{"tenant_id": filter.TenantID},
		Page:    dto.PageRequest{Page: page, PageSize: limit},
	})
}
