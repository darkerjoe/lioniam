// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Domain event history read-side DTO
// +----------------------------------------------------------------------
package service

import (
	"encoding/json"
	"time"

	"github.com/darkerjoe/lioniam/application/domain"
)

// EventHistoryDTO is the read-side transport DTO for projected domain events.
type EventHistoryDTO struct {
	EventID       string          `json:"event_id"`
	AggregateType string          `json:"aggregate_type"`
	AggregateID   string          `json:"aggregate_id"`
	EventType     string          `json:"event_type"`
	Payload       json.RawMessage `json:"payload"`
	OccurredAt    time.Time       `json:"occurred_at"`
	ProjectedAt   time.Time       `json:"projected_at"`
}

// ApplicationEventDTO adds the application-specific app_id field.
type ApplicationEventDTO struct {
	EventHistoryDTO
	AppID string `json:"app_id"`
}

// EventHistoryDTOFrom maps a domain event history record to the read DTO.
func EventHistoryDTOFrom(event domain.EventHistoryRecord) EventHistoryDTO {
	return EventHistoryDTO{
		EventID: event.EventID, AggregateType: event.AggregateType, AggregateID: event.AggregateID,
		EventType: event.EventType, Payload: event.Payload, OccurredAt: event.OccurredAt,
		ProjectedAt: event.ProjectedAt,
	}
}
