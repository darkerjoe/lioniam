// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Remote audit writer for central LionIAM audit ingestion
// +----------------------------------------------------------------------
package projectionadmin

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	auditdomain "github.com/darkerjoe/lioniam/audit/domain"
)

// RemoteAuditWriter sends audit events to LionIAM /v1/internal/audit-events.
type RemoteAuditWriter struct {
	Endpoint string
	Token    string
	Client   *http.Client
}

// NewRemoteAuditWriter creates a remote audit writer. Token should be a client
// access token with the iam.audit.write scope.
func NewRemoteAuditWriter(endpoint, token string) *RemoteAuditWriter {
	return &RemoteAuditWriter{
		Endpoint: strings.TrimRight(strings.TrimSpace(endpoint), "/"),
		Token:    strings.TrimSpace(token),
		Client:   &http.Client{Timeout: 10 * time.Second},
	}
}

// Record implements AuditWriter.
func (w *RemoteAuditWriter) Record(ctx context.Context, event auditdomain.AuditEvent) error {
	if w == nil || w.Endpoint == "" {
		return fmt.Errorf("projectionadmin: remote audit endpoint is empty")
	}
	client := w.Client
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	payload := map[string]any{
		"occurred_at": event.OccurredAt, "tenant_id": event.TenantID, "app_id": event.AppID,
		"actor_type": event.ActorType, "actor_id": event.ActorID, "actor_ip": event.ActorIP,
		"action": event.Action, "target_type": event.TargetType, "target_id": event.TargetID,
		"result": event.Result, "reason": event.Reason, "request_id": event.RequestID,
		"metadata": json.RawMessage(event.Metadata),
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("projectionadmin: encode remote audit: %w", err)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, w.Endpoint, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("projectionadmin: create remote audit request: %w", err)
	}
	request.Header.Set("Content-Type", "application/json")
	if w.Token != "" {
		request.Header.Set("Authorization", "Bearer "+w.Token)
	}
	response, err := client.Do(request)
	if err != nil {
		return fmt.Errorf("projectionadmin: remote audit request: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		message, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
		return fmt.Errorf("projectionadmin: remote audit status %d: %s", response.StatusCode, strings.TrimSpace(string(message)))
	}
	return nil
}
