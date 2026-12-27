// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM application/service/events
// +----------------------------------------------------------------------
package service

import (
	"context"
	"encoding/json"
	"time"

	"github.com/darkerjoe/liongo/ddd/domain/event"
	"github.com/darkerjoe/lioniam/application/domain"
	auditdomain "github.com/darkerjoe/lioniam/audit/domain"
	"github.com/darkerjoe/lioniam/platform/ids"
)

type applicationOutboxPayload struct {
	Name        string    `json:"name"`
	OccurredOn  time.Time `json:"occurred_on"`
	ActorUserID string    `json:"actor_user_id,omitempty"`
	Data        any       `json:"data"`
}

func (s *Service) enqueueApplicationEvents(ctx context.Context, app domain.Application, actorUserID string) error {
	return s.enqueueDomainEvents(ctx, "application", app.AppID(), app.Events(), actorUserID)
}

func (s *Service) enqueueDomainEvents(ctx context.Context, aggregateType, aggregateID string, events []event.Event, actorUserID string) error {
	for _, domainEvent := range events {
		eventType := domainEvent.GetName()
		if typed, ok := domainEvent.(domain.ApplicationEvent); ok {
			eventType = typed.OutboxEventType()
		}
		eventID, err := ids.New()
		if err != nil {
			return err
		}
		payload, err := json.Marshal(applicationOutboxPayload{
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
			ID: eventID, EventType: eventType, AggregateType: aggregateType, AggregateID: aggregateID,
			Payload: payload, AvailableAt: availableAt,
		}); err != nil {
			return err
		}
	}
	return nil
}
