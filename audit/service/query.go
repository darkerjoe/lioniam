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

	"github.com/darkerjoe/lioniam/audit/domain"
)

type QueryService struct {
	repo domain.AuditQueryRepository
}

func NewQueryService(repo domain.AuditQueryRepository) (*QueryService, error) {
	if repo == nil {
		return nil, fmt.Errorf("audit query service: repository is required")
	}
	return &QueryService{repo: repo}, nil
}

func (s *QueryService) List(ctx context.Context, filter domain.AuditFilter) ([]domain.AuditEvent, int64, error) {
	if filter.Limit <= 0 {
		filter.Limit = 20
	}
	if filter.Limit > 100 {
		filter.Limit = 100
	}
	if filter.Offset < 0 {
		filter.Offset = 0
	}
	return s.repo.List(ctx, filter)
}
