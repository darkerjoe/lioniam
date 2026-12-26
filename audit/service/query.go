// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: 审计事件查询用例（M4）
// +----------------------------------------------------------------------
package service

import (
	"context"
	"fmt"

	"github.com/darkerjoe/liongo/ddd/application/dto"
	"github.com/darkerjoe/liongo/ddd/infrastructure/dao"
	"github.com/darkerjoe/lioniam/audit/domain"
)

type QueryService struct {
	reader dao.ReadDAO[AuditEventDTO]
}

// NewQueryService creates the audit read-side use case.
func NewQueryService(reader dao.ReadDAO[AuditEventDTO]) (*QueryService, error) {
	if reader == nil {
		return nil, fmt.Errorf("audit query service: read DAO is required")
	}
	return &QueryService{reader: reader}, nil
}

// List reads audit events through Liongo's ReadDAO/DTO contracts.
func (s *QueryService) List(ctx context.Context, filter domain.AuditFilter) (ListAuditEventsResult, error) {
	page := filter.Limit
	if page <= 0 {
		page = 20
	}
	if page > 100 {
		page = 100
	}
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}
	pageNumber := offset/page + 1
	query := dao.Query{
		Filters: auditFilters(filter),
		Page:    dto.PageRequest{Page: pageNumber, PageSize: page},
	}
	return s.reader.List(ctx, query)
}

func auditFilters(filter domain.AuditFilter) map[string]any {
	filters := make(map[string]any, 6)
	if filter.TenantID != "" {
		filters["tenant_id"] = filter.TenantID
	}
	if filter.ActorType != "" {
		filters["actor_type"] = filter.ActorType
	}
	if filter.ActorID != "" {
		filters["actor_id"] = filter.ActorID
	}
	if filter.Action != "" {
		filters["action"] = filter.Action
	}
	if filter.From != nil {
		filters["from"] = *filter.From
	}
	if filter.To != nil {
		filters["to"] = *filter.To
	}
	return filters
}
