package projection

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/darkerjoe/lioniam/application/domain"
	auditdomain "github.com/darkerjoe/lioniam/audit/domain"
)

// HistoryRecorder 是应用事件历史投影的写入端口。
type HistoryRecorder interface {
	Record(ctx context.Context, record domain.ApplicationEventRecord) error
}

// HistoryProjector 把 Outbox 中的应用领域事件投影到应用事件历史读模型。
// 投影以 event_id 幂等，可安全处理 Outbox 的至少一次投递。
type HistoryProjector struct {
	History HistoryRecorder
}

func (p *HistoryProjector) Handle(ctx context.Context, event auditdomain.OutboxEvent) error {
	if p == nil || p.History == nil {
		return fmt.Errorf("application event projector: history recorder is required")
	}
	if !strings.HasPrefix(event.EventType, "application.") {
		return fmt.Errorf("application event projector: unsupported event type %q", event.EventType)
	}
	occurredAt := event.AvailableAt
	if occurredAt.IsZero() {
		occurredAt = time.Now().UTC()
	}
	return p.History.Record(ctx, domain.ApplicationEventRecord{
		EventID: event.ID, AppID: event.AggregateID, EventType: event.EventType,
		Payload: event.Payload, OccurredAt: occurredAt,
	})
}
