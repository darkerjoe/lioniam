// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Tenant query contracts for Liongo CQRS/ReadDAO
// +----------------------------------------------------------------------
package service

import (
	"context"
	"fmt"

	"github.com/darkerjoe/liongo/ddd/application/dto"
	"github.com/darkerjoe/liongo/ddd/application/query"
	"github.com/darkerjoe/liongo/ddd/infrastructure/dao"
)

// ListTenantsQuery reads tenants through the read-side DAO.
type ListTenantsQuery struct {
	Status string
	Limit  int
	Offset int
}

func (ListTenantsQuery) QueryName() string { return "tenancy.list" }

// ListTenantsResult is the tenant list result DTO.
type ListTenantsResult = dto.PageResult[TenantDTO]

var _ query.Query = ListTenantsQuery{}

// TenantQuery is the read-side tenant use case.
type TenantQuery struct {
	reader dao.ReadDAO[TenantDTO]
}

func NewTenantQuery(reader dao.ReadDAO[TenantDTO]) (*TenantQuery, error) {
	if reader == nil {
		return nil, fmt.Errorf("tenant query service: read DAO is required")
	}
	return &TenantQuery{reader: reader}, nil
}

func (q *TenantQuery) List(ctx context.Context, filter ListTenantsQuery) (ListTenantsResult, error) {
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
	query := dao.Query{
		Filters: map[string]any{"status": filter.Status},
		Page:    dto.PageRequest{Page: page, PageSize: limit},
	}
	return q.reader.List(ctx, query)
}
