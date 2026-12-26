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
	"strings"
	"time"

	"github.com/darkerjoe/liongo/ops/admin"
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

// Record implements ops/admin.Auditor.
func (a *Auditor) Record(ctx context.Context, event admin.AuditEvent) error {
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
	component := event.Component
	if component == "" {
		component = "projection"
	}
	target := event.Projection
	if target == "" {
		target = event.Name
	}
	if target == "" {
		target = event.Target
	}
	action := event.Action
	if action == "" {
		action = "maintenance"
	}
	if !strings.Contains(action, ".") {
		action = component + "." + action
	}
	result := event.Result
	if result == "" {
		result = "success"
		if !event.Success {
			result = "failure"
		}
	}
	metadata, err := json.Marshal(map[string]any{
		"component": component, "projection": target, "name": event.Name,
		"action": event.Action, "request_id": event.RequestID,
		"operation_id": event.OperationID,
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
		Action:  action, TargetType: component, TargetID: target,
		Result: result, Reason: event.Error, RequestID: event.RequestID,
		Metadata: metadata,
	}
	if err := a.Writer.Record(ctx, auditEvent); err != nil {
		return fmt.Errorf("projectionadmin: record audit: %w", err)
	}
	return nil
}

// RecordMaintenance is retained for callers using the previous projection
// maintenance API. New code should call Record.
func (a *Auditor) RecordMaintenance(ctx context.Context, event admin.AuditEvent) error {
	return a.Record(ctx, event)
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
