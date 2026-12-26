// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Audit read-side DTO
// +----------------------------------------------------------------------
package service

import (
	"encoding/json"
	"time"

	"github.com/darkerjoe/lioniam/audit/domain"
)

// AuditEventDTO is the read-side transport DTO for audit events.
type AuditEventDTO struct {
	ID         string          `json:"id"`
	OccurredAt time.Time       `json:"occurred_at"`
	TenantID   *string         `json:"tenant_id"`
	AppID      *string         `json:"app_id"`
	ActorType  string          `json:"actor_type"`
	ActorID    *string         `json:"actor_id"`
	ActorIP    *string         `json:"actor_ip"`
	Action     string          `json:"action"`
	TargetType *string         `json:"target_type"`
	TargetID   *string         `json:"target_id"`
	Result     string          `json:"result"`
	Reason     *string         `json:"reason"`
	RequestID  *string         `json:"request_id"`
	Metadata   json.RawMessage `json:"metadata"`
}

// NewAuditEventDTO maps a domain event to the read-side DTO.
func NewAuditEventDTO(event domain.AuditEvent) AuditEventDTO {
	dto := AuditEventDTO{
		ID: event.ID, OccurredAt: event.OccurredAt, ActorType: event.ActorType, ActorID: nullable(event.ActorID),
		ActorIP: nullable(event.ActorIP), Action: event.Action, TargetType: nullable(event.TargetType),
		TargetID: nullable(event.TargetID), Result: event.Result, Reason: nullable(event.Reason),
		RequestID: nullable(event.RequestID), Metadata: event.Metadata,
	}
	dto.TenantID = nullable(event.TenantID)
	dto.AppID = nullable(event.AppID)
	if len(dto.Metadata) == 0 {
		dto.Metadata = nil
	}
	return dto
}

func nullable(value string) *string {
	if value == "" {
		return nil
	}
	copy := value
	return &copy
}
