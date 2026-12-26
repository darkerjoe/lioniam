// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Role query contracts for Liongo CQRS/ReadDAO
// +----------------------------------------------------------------------
package service

import (
	"context"
	"fmt"

	"github.com/darkerjoe/liongo/ddd/application/dto"
	"github.com/darkerjoe/liongo/ddd/application/query"
	"github.com/darkerjoe/liongo/ddd/infrastructure/dao"
)

// ListRolesQuery reads roles through the read-side DAO.
type ListRolesQuery struct {
	TenantID string
	Limit    int
	Offset   int
}

func (ListRolesQuery) QueryName() string { return "authz.roles.list" }

// ListRolesResult is the role list result DTO.
type ListRolesResult = dto.PageResult[RoleDTO]

var _ query.Query = ListRolesQuery{}

// RoleQuery is the read-side role use case.
type RoleQuery struct {
	reader dao.ReadDAO[RoleDTO]
}

func NewRoleQuery(reader dao.ReadDAO[RoleDTO]) (*RoleQuery, error) {
	if reader == nil {
		return nil, fmt.Errorf("role query service: read DAO is required")
	}
	return &RoleQuery{reader: reader}, nil
}

func (q *RoleQuery) List(ctx context.Context, filter ListRolesQuery) (ListRolesResult, error) {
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
