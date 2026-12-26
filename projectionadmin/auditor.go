// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM audit adapter for Liongo projection maintenance
// +----------------------------------------------------------------------
package projectionadmin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/darkerjoe/liongo/ddd/infrastructure/projection"
	auditdomain "github.com/darkerjoe/lioniam/audit/domain"
	"github.com/darkerjoe/lioniam/platform/ids"
)

// AuditWriter records LionIAM audit events.
type AuditWriter interface {
	Record(ctx context.Context, event auditdomain.AuditEvent) error
}

// Auditor maps Liongo maintenance events into LionIAM audit_events.
type Auditor struct {
	Writer AuditWriter
	Now    func() time.Time
}

// NewAuditor creates a Liongo maintenance auditor backed by a LionIAM audit
// writer (for example audit/infra.AuditStore).
func NewAuditor(writer AuditWriter) *Auditor {
	return &Auditor{Writer: writer, Now: func() time.Time { return time.Now().UTC() }}
}

// RecordMaintenance implements projection.MaintenanceAuditor.
func (a *Auditor) RecordMaintenance(ctx context.Context, event projection.MaintenanceEvent) error {
	if a == nil || a.Writer == nil {
		return errors.New("projectionadmin: audit writer is nil")
	}
	id, err := ids.New()
	if err != nil {
		return fmt.Errorf("projectionadmin: audit id: %w", err)
	}
	occurredAt := event.OccurredAt.UTC()
	if occurredAt.IsZero() {
		occurredAt = a.Now().UTC()
	}
	result := "success"
	if !event.Success {
		result = "failure"
	}
	action := "projection." + event.Action
	if event.Action == "" {
		action = "projection.maintenance"
	}
	metadata, err := json.Marshal(map[string]any{
		"projection": event.Projection,
		"action":     event.Action,
		"request_id": event.RequestID,
	})
	if err != nil {
		return fmt.Errorf("projectionadmin: audit metadata: %w", err)
	}
	actorType := event.Identity.SubjectType
	if actorType == "" {
		actorType = "system"
	}
	auditEvent := auditdomain.AuditEvent{
		ID: id, OccurredAt: occurredAt, TenantID: event.Identity.TenantID,
		ActorType: actorType, ActorID: event.Identity.SubjectID,
		ActorIP: remoteHost(event.RemoteAddr),
		Action:  action, TargetType: "projection", TargetID: event.Projection,
		Result: result, Reason: event.Error, RequestID: event.RequestID,
		Metadata: metadata,
	}
	if err := a.Writer.Record(ctx, auditEvent); err != nil {
		return fmt.Errorf("projectionadmin: record audit: %w", err)
	}
	return nil
}

func remoteHost(remote string) string {
	if remote == "" {
		return ""
	}
	host, _, err := net.SplitHostPort(remote)
	if err == nil {
		return host
	}
	return remote
}
