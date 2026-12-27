// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Role binding query contracts for Liongo CQRS/ReadDAO
// +----------------------------------------------------------------------
package service

import (
	"context"
	"fmt"

	"github.com/darkerjoe/liongo/ddd/application/dto"
	"github.com/darkerjoe/liongo/ddd/application/query"
	"github.com/darkerjoe/liongo/ddd/infrastructure/dao"
)

// ListRoleBindingsQuery reads role bindings through the read-side DAO.
type ListRoleBindingsQuery struct {
	TenantID  string
	SubjectID string
	RoleID    string
	Limit     int
	Offset    int
}

func (ListRoleBindingsQuery) QueryName() string { return "authz.bindings.list" }

// ListRoleBindingsResult is the binding list result DTO.
type ListRoleBindingsResult = dto.PageResult[RoleBindingDTO]

var _ query.Query = ListRoleBindingsQuery{}

// RoleBindingQuery is the read-side role binding use case.
type RoleBindingQuery struct {
	reader dao.ReadDAO[RoleBindingDTO]
}

func NewRoleBindingQuery(reader dao.ReadDAO[RoleBindingDTO]) (*RoleBindingQuery, error) {
	if reader == nil {
		return nil, fmt.Errorf("role binding query service: read DAO is required")
	}
	return &RoleBindingQuery{reader: reader}, nil
}

func (q *RoleBindingQuery) List(ctx context.Context, filter ListRoleBindingsQuery) (ListRoleBindingsResult, error) {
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
			"tenant_id": filter.TenantID, "subject_id": filter.SubjectID, "role_id": filter.RoleID,
		},
		Page: dto.PageRequest{Page: page, PageSize: limit},
	})
}
