// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM application/service/history
// +----------------------------------------------------------------------
package service

import (
	"context"
	"strings"

	"github.com/darkerjoe/lioniam/application/domain"
	"github.com/google/uuid"
)

// ListApplicationEvents 读取应用事件历史读模型。
func (s *Service) ListApplicationEvents(ctx context.Context, appID, eventType string, limit, offset int) ([]domain.EventHistoryRecord, int64, error) {
	if _, err := uuid.Parse(appID); err != nil {
		return nil, 0, domain.ErrNotFound
	}
	return s.ListAggregateEvents(ctx, "application", appID, eventType, limit, offset)
}

// ListAggregateEvents 读取任意聚合类型的事件历史。调用方负责校验聚合是否存在和权限。
func (s *Service) ListAggregateEvents(ctx context.Context, aggregateType, aggregateID, eventType string, limit, offset int) ([]domain.EventHistoryRecord, int64, error) {
	if _, err := uuid.Parse(aggregateID); err != nil {
		return nil, 0, domain.ErrNotFound
	}
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}
	return s.opts.History.List(ctx, aggregateType, aggregateID, strings.TrimSpace(eventType), limit, offset)
}
