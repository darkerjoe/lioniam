// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Platform admin query contracts for Liongo CQRS/ReadDAO
// +----------------------------------------------------------------------
package service

import (
	"context"
	"fmt"

	"github.com/darkerjoe/liongo/ddd/application/dto"
	"github.com/darkerjoe/liongo/ddd/application/query"
	"github.com/darkerjoe/liongo/ddd/infrastructure/dao"
)

// ListPlatformAdminsQuery reads platform admins through the read-side DAO.
type ListPlatformAdminsQuery struct {
	Limit  int
	Offset int
}

func (ListPlatformAdminsQuery) QueryName() string { return "authz.platform_admins.list" }

// ListPlatformAdminsResult is the platform admin list result DTO.
type ListPlatformAdminsResult = dto.PageResult[PlatformAdminDTO]

var _ query.Query = ListPlatformAdminsQuery{}

// PlatformAdminQuery is the read-side platform admin use case.
type PlatformAdminQuery struct {
	reader dao.ReadDAO[PlatformAdminDTO]
}

func NewPlatformAdminQuery(reader dao.ReadDAO[PlatformAdminDTO]) (*PlatformAdminQuery, error) {
	if reader == nil {
		return nil, fmt.Errorf("platform admin query service: read DAO is required")
	}
	return &PlatformAdminQuery{reader: reader}, nil
}

func (q *PlatformAdminQuery) List(ctx context.Context, filter ListPlatformAdminsQuery) (ListPlatformAdminsResult, error) {
	limit := filter.Limit
	if limit <= 0 {
		limit = 20
	}
	if limit > 1000 {
		limit = 1000
	}
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}
	page := offset/limit + 1
	return q.reader.List(ctx, dao.Query{Page: dto.PageRequest{Page: page, PageSize: limit}})
}
