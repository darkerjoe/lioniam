package domain

import (
	"context"
	"encoding/json"
	"time"
)

// ApplicationEventRecord 是应用事件历史读模型的一条记录。
type ApplicationEventRecord struct {
	EventID     string
	AppID       string
	EventType   string
	Payload     json.RawMessage
	OccurredAt  time.Time
	ProjectedAt time.Time
}

// EventHistoryRepository 是应用事件历史读模型的仓储端口。
type EventHistoryRepository interface {
	Record(ctx context.Context, record ApplicationEventRecord) error
	List(ctx context.Context, appID string, limit, offset int) ([]ApplicationEventRecord, int64, error)
}
