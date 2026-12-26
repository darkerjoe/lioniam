// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Audit ingestion use case for Liongo CQRS pilot
// +----------------------------------------------------------------------
package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/darkerjoe/liongo/ddd/application/command"
	"github.com/darkerjoe/lioniam/audit/domain"
	"github.com/darkerjoe/lioniam/platform/ids"
	"github.com/google/uuid"
)

// ErrInvalidAuditInput marks validation failures that map to HTTP 400.
var ErrInvalidAuditInput = errors.New("audit: invalid input")

// IngestAuditCommand is the CQRS command for service-side audit ingestion.
type IngestAuditCommand struct {
	ID         string
	OccurredAt *time.Time
	TenantID   string
	AppID      string
	ActorType  string
	ActorID    string
	ActorIP    string
	Action     string
	TargetType string
	TargetID   string
	Result     string
	Reason     string
	RequestID  string
	Metadata   []byte
}

func (IngestAuditCommand) CommandName() string { return "audit.ingest" }

// CommandID returns the audit event id, suitable for CQRS idempotency support.
func (c IngestAuditCommand) CommandID() string { return c.ID }

var _ command.Command = IngestAuditCommand{}

// IngestService validates and records audit events.
type IngestService struct {
	Writer domain.AuditWriter
	Now    func() time.Time
}

// NewIngestService creates an audit ingestion use case.
func NewIngestService(writer domain.AuditWriter) (*IngestService, error) {
	if writer == nil {
		return nil, fmt.Errorf("audit ingest service: writer is required")
	}
	return &IngestService{Writer: writer, Now: func() time.Time { return time.Now().UTC() }}, nil
}

// Ingest validates a command and appends one audit event.
func (s *IngestService) Ingest(ctx context.Context, command IngestAuditCommand) error {
	if s == nil || s.Writer == nil {
		return errors.New("audit ingest service: writer is missing")
	}
	if command.ID == "" {
		id, err := ids.New()
		if err != nil {
			return err
		}
		command.ID = id
	}
	if command.OccurredAt != nil {
		occurred := command.OccurredAt.UTC()
		command.OccurredAt = &occurred
	}
	if err := validateIngestCommand(&command); err != nil {
		return err
	}
	occurredAt := time.Now().UTC()
	if s.Now != nil {
		occurredAt = s.Now().UTC()
	}
	if command.OccurredAt != nil {
		occurredAt = *command.OccurredAt
	}
	metadata := command.Metadata
	if len(metadata) == 0 {
		metadata = []byte(`{}`)
	}
	return s.Writer.Record(ctx, domain.AuditEvent{
		ID: command.ID, OccurredAt: occurredAt, TenantID: command.TenantID, AppID: command.AppID,
		ActorType: command.ActorType, ActorID: command.ActorID, ActorIP: command.ActorIP,
		Action: command.Action, TargetType: command.TargetType, TargetID: command.TargetID,
		Result: command.Result, Reason: command.Reason, RequestID: command.RequestID,
		Metadata: metadata,
	})
}

func validateIngestCommand(command *IngestAuditCommand) error {
	if command.ID == "" {
		return fmt.Errorf("%w: id is required", ErrInvalidAuditInput)
	}
	if command.Action == "" || command.ActorType == "" {
		return fmt.Errorf("%w: action and actor_type are required", ErrInvalidAuditInput)
	}
	if command.Result == "" {
		command.Result = "success"
	}
	if command.Result != "success" && command.Result != "failure" {
		return fmt.Errorf("%w: invalid result", ErrInvalidAuditInput)
	}
	if len(command.Metadata) > 0 && !json.Valid(command.Metadata) {
		return fmt.Errorf("%w: invalid metadata", ErrInvalidAuditInput)
	}
	if command.TenantID != "" {
		if _, err := uuid.Parse(command.TenantID); err != nil {
			return fmt.Errorf("%w: invalid tenant_id", ErrInvalidAuditInput)
		}
	}
	if command.AppID != "" {
		if _, err := uuid.Parse(command.AppID); err != nil {
			return fmt.Errorf("%w: invalid app_id", ErrInvalidAuditInput)
		}
	}
	if command.ActorIP != "" && net.ParseIP(command.ActorIP) == nil {
		return fmt.Errorf("%w: invalid actor_ip", ErrInvalidAuditInput)
	}
	return nil
}
