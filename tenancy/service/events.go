// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM tenancy/service/events
// +----------------------------------------------------------------------
package service

import (
	"context"
	"encoding/json"
	"time"

	auditdomain "github.com/darkerjoe/lioniam/audit/domain"
	"github.com/darkerjoe/lioniam/platform/ids"
	"github.com/darkerjoe/lioniam/tenancy/domain"
)

type tenantOutboxPayload struct {
	Name        string    `json:"name"`
	OccurredOn  time.Time `json:"occurred_on"`
	ActorUserID string    `json:"actor_user_id,omitempty"`
	Data        any       `json:"data"`
}

func (s *Service) enqueueTenantEvents(ctx context.Context, tenant domain.Tenant, actorUserID string) error {
	for _, domainEvent := range tenant.Events() {
		eventType := domainEvent.GetName()
		if typed, ok := domainEvent.(domain.TenantEvent); ok {
			eventType = typed.OutboxEventType()
		}
		eventID, err := ids.New()
		if err != nil {
			return err
		}
		payload, err := json.Marshal(tenantOutboxPayload{
			Name: domainEvent.GetName(), OccurredOn: domainEvent.GetOccurredOn(),
			ActorUserID: actorUserID, Data: domainEvent.GetAttr(),
		})
		if err != nil {
			return err
		}
		availableAt := domainEvent.GetOccurredOn()
		if availableAt.IsZero() {
			availableAt = s.now()
		}
		if err := s.opts.Outbox.Enqueue(ctx, auditdomain.OutboxEvent{
			ID: eventID, EventType: eventType, AggregateType: "tenant", AggregateID: tenant.ID(),
			Payload: payload, AvailableAt: availableAt,
		}); err != nil {
			return err
		}
	}
	return nil
}
