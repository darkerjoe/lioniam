// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM application/domain/history
// +----------------------------------------------------------------------
package domain

import (
	"context"
	"encoding/json"
	"time"
)

// EventHistoryRecord 是领域事件历史读模型的一条记录。
type EventHistoryRecord struct {
	EventID       string
	AggregateType string
	AggregateID   string
	EventType     string
	Payload       json.RawMessage
	OccurredAt    time.Time
	ProjectedAt   time.Time
}

// EventHistoryRepository 是领域事件历史读模型的仓储端口。
type EventHistoryRepository interface {
	Record(ctx context.Context, record EventHistoryRecord) error
	List(ctx context.Context, aggregateType, aggregateID, eventType string, limit, offset int) ([]EventHistoryRecord, int64, error)
	Cleanup(ctx context.Context, before time.Time) (int64, error)
}
