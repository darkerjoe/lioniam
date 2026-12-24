package service

import (
	"context"

	"github.com/darkerjoe/lioniam/application/domain"
	"github.com/google/uuid"
)

// ListApplicationEvents 读取应用事件历史读模型。
func (s *Service) ListApplicationEvents(ctx context.Context, appID string, limit, offset int) ([]domain.ApplicationEventRecord, int64, error) {
	if _, err := uuid.Parse(appID); err != nil {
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
	return s.opts.History.List(ctx, appID, limit, offset)
}
