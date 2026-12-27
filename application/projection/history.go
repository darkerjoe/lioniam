// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM application/projection/history
// +----------------------------------------------------------------------
package projection

import (
	"context"
	"fmt"
	"time"

	"github.com/darkerjoe/lioniam/application/domain"
	auditdomain "github.com/darkerjoe/lioniam/audit/domain"
)

// HistoryRecorder 是领域事件历史投影的写入端口。
type HistoryRecorder interface {
	Record(ctx context.Context, record domain.EventHistoryRecord) error
}

// HistoryProjector 把 Outbox 中的领域事件投影到领域事件历史读模型。
// 投影以 event_id 幂等，可安全处理 Outbox 的至少一次投递。
type HistoryProjector struct {
	History HistoryRecorder
}

func (p *HistoryProjector) Handle(ctx context.Context, event auditdomain.OutboxEvent) error {
	if p == nil || p.History == nil {
		return fmt.Errorf("domain event projector: history recorder is required")
	}
	occurredAt := event.AvailableAt
	if occurredAt.IsZero() {
		occurredAt = time.Now().UTC()
	}
	return p.History.Record(ctx, domain.EventHistoryRecord{
		EventID: event.ID, AggregateType: event.AggregateType, AggregateID: event.AggregateID,
		EventType: event.EventType, Payload: event.Payload, OccurredAt: occurredAt,
	})
}
