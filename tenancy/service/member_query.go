// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Tenant member query contracts for Liongo CQRS/ReadDAO
// +----------------------------------------------------------------------
package service

import (
	"context"
	"fmt"

	"github.com/darkerjoe/liongo/ddd/application/dto"
	"github.com/darkerjoe/liongo/ddd/application/query"
	"github.com/darkerjoe/liongo/ddd/infrastructure/dao"
	"github.com/darkerjoe/lioniam/tenancy/domain"
)

// ListMembersQuery reads tenant members through the join read model.
type ListMembersQuery struct {
	TenantID string
	Limit    int
	Offset   int
}

func (ListMembersQuery) QueryName() string { return "tenancy.members.list" }

// ListMembersResult is the member list result DTO.
type ListMembersResult = dto.PageResult[MemberDTO]

var _ query.Query = ListMembersQuery{}

// MemberQuery is the read-side member use case.
type MemberQuery struct {
	reader  dao.ReadDAO[MemberDTO]
	tenants domain.TenantRepository
}

func NewMemberQuery(reader dao.ReadDAO[MemberDTO], tenants domain.TenantRepository) (*MemberQuery, error) {
	if reader == nil || tenants == nil {
		return nil, fmt.Errorf("member query service: read DAO and tenant repository are required")
	}
	return &MemberQuery{reader: reader, tenants: tenants}, nil
}

func (q *MemberQuery) List(ctx context.Context, filter ListMembersQuery) (ListMembersResult, error) {
	if _, err := q.tenants.FindByID(ctx, filter.TenantID); err != nil {
		return ListMembersResult{}, err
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
		Filters: map[string]any{"tenant_id": filter.TenantID},
		Page:    dto.PageRequest{Page: page, PageSize: limit},
	})
}
