// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Admin API：审计事件查询（M4）
// +----------------------------------------------------------------------
package interfaces

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/darkerjoe/liongo/core"
	auditdomain "github.com/darkerjoe/lioniam/audit/domain"
	auditservice "github.com/darkerjoe/lioniam/audit/service"
	oauthservice "github.com/darkerjoe/lioniam/oauth/service"
	"github.com/darkerjoe/lioniam/platform/ids"
	"github.com/darkerjoe/lioniam/platform/response"
	"github.com/google/uuid"
)

type TokenVerifier interface {
	VerifyAccessToken(ctx context.Context, raw string) (oauthservice.AccessToken, error)
}

type PermissionChecker interface {
	CheckPlatformAdmin(ctx context.Context, userID string) error
	CheckTenantPermission(ctx context.Context, userID, tenantID, permissionKey string) error
}

type API struct {
	Service *auditservice.QueryService
	Tokens  TokenVerifier
	Authz   PermissionChecker
	Writer  AuditWriter
}

// AuditWriter stores service-ingested audit events.
type AuditWriter interface {
	Record(ctx context.Context, event auditdomain.AuditEvent) error
}

func (a *API) AdminAuditEvents(ctx context.Context, invocation core.Invocation) (core.Reply, error) {
	if a.Service == nil || a.Tokens == nil || a.Authz == nil {
		return response.Fail(http.StatusServiceUnavailable, 50300, "audit service unavailable"), nil
	}
	r, err := rawRequest(invocation)
	if err != nil {
		return response.Fail(http.StatusBadRequest, 40000, err.Error()), nil
	}
	if r.Method != http.MethodGet {
		return response.Fail(http.StatusMethodNotAllowed, 40500, "method not allowed"), nil
	}
	access, err := a.authenticateAdmin(ctx, r)
	if err != nil {
		return a.fail(err), nil
	}
	query := r.URL.Query()
	tenantID := strings.TrimSpace(query.Get("tenant_id"))
	if tenantID != "" {
		if err := a.Authz.CheckTenantPermission(ctx, access.SubjectID, tenantID, "iam.audit.read"); err != nil {
			return a.fail(err), nil
		}
	} else if err := a.Authz.CheckPlatformAdmin(ctx, access.SubjectID); err != nil {
		return a.fail(err), nil
	}
	page := 1
	size := 20
	if value := strings.TrimSpace(query.Get("page")); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed < 1 {
			return response.Fail(http.StatusBadRequest, 40000, "invalid page"), nil
		}
		page = parsed
	}
	if value := strings.TrimSpace(query.Get("size")); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed < 1 || parsed > 100 {
			return response.Fail(http.StatusBadRequest, 40000, "invalid size"), nil
		}
		size = parsed
	}
	filter := auditdomain.AuditFilter{
		TenantID: tenantID, ActorType: strings.TrimSpace(query.Get("actor_type")),
		ActorID: strings.TrimSpace(query.Get("actor_id")), Action: strings.TrimSpace(query.Get("action")),
		Limit: size, Offset: (page - 1) * size,
	}
	if value := strings.TrimSpace(query.Get("from")); value != "" {
		parsed, err := time.Parse(time.RFC3339, value)
		if err != nil {
			return response.Fail(http.StatusBadRequest, 40000, "invalid from"), nil
		}
		filter.From = &parsed
	}
	if value := strings.TrimSpace(query.Get("to")); value != "" {
		parsed, err := time.Parse(time.RFC3339, value)
		if err != nil {
			return response.Fail(http.StatusBadRequest, 40000, "invalid to"), nil
		}
		filter.To = &parsed
	}
	events, total, err := a.Service.List(ctx, filter)
	if err != nil {
		return response.Fail(http.StatusInternalServerError, 50000, "审计查询失败"), nil
	}
	items := make([]map[string]any, 0, len(events))
	for _, event := range events {
		items = append(items, auditEventResponse(event))
	}
	pages := 0
	if total > 0 {
		pages = int((total + int64(size) - 1) / int64(size))
	}
	return core.Reply{
		Data: core.Envelope{
			Code: 0, Message: "ok", Data: items,
			Meta: &core.PageMeta{Page: page, Size: size, Total: total, Pages: pages},
		},
		Attributes: map[string]any{"api.status": http.StatusOK},
	}, nil
}

// IngestAuditEvent accepts an audit event from a trusted LionIAM service client.
// The caller must be a client token with the iam.audit.write scope.
func (a *API) IngestAuditEvent(ctx context.Context, invocation core.Invocation) (core.Reply, error) {
	if a.Writer == nil || a.Tokens == nil {
		return response.Fail(http.StatusServiceUnavailable, 50300, "audit service unavailable"), nil
	}
	r, err := rawRequest(invocation)
	if err != nil {
		return response.Fail(http.StatusBadRequest, 40000, err.Error()), nil
	}
	if r.Method != http.MethodPost {
		return response.Fail(http.StatusMethodNotAllowed, 40500, "method not allowed"), nil
	}
	if _, err := a.authenticateService(ctx, r, "iam.audit.write"); err != nil {
		return a.fail(err), nil
	}
	var body auditIngestBody
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		return response.Fail(http.StatusBadRequest, 40000, "invalid request body"), nil
	}
	if strings.TrimSpace(body.Action) == "" || strings.TrimSpace(body.ActorType) == "" {
		return response.Fail(http.StatusBadRequest, 40000, "action and actor_type are required"), nil
	}
	if body.Result == "" {
		body.Result = "success"
	}
	if body.Result != "success" && body.Result != "failure" {
		return response.Fail(http.StatusBadRequest, 40000, "invalid result"), nil
	}
	if len(body.Metadata) > 0 && !json.Valid(body.Metadata) {
		return response.Fail(http.StatusBadRequest, 40000, "invalid metadata"), nil
	}
	if body.TenantID != "" {
		if _, err := uuid.Parse(body.TenantID); err != nil {
			return response.Fail(http.StatusBadRequest, 40000, "invalid tenant_id"), nil
		}
	}
	if body.AppID != "" {
		if _, err := uuid.Parse(body.AppID); err != nil {
			return response.Fail(http.StatusBadRequest, 40000, "invalid app_id"), nil
		}
	}
	if body.ActorIP != "" && net.ParseIP(body.ActorIP) == nil {
		return response.Fail(http.StatusBadRequest, 40000, "invalid actor_ip"), nil
	}
	if len(body.Metadata) == 0 {
		body.Metadata = json.RawMessage(`{}`)
	}
	id, err := ids.New()
	if err != nil {
		return response.Fail(http.StatusInternalServerError, 50000, "audit id failed"), nil
	}
	occurredAt := time.Now().UTC()
	if body.OccurredAt != nil {
		occurredAt = body.OccurredAt.UTC()
	}
	event := auditdomain.AuditEvent{
		ID: id, OccurredAt: occurredAt, TenantID: body.TenantID, AppID: body.AppID,
		ActorType: body.ActorType, ActorID: body.ActorID, ActorIP: body.ActorIP,
		Action: body.Action, TargetType: body.TargetType, TargetID: body.TargetID,
		Result: body.Result, Reason: body.Reason, RequestID: body.RequestID,
		Metadata: body.Metadata,
	}
	if err := a.Writer.Record(ctx, event); err != nil {
		return response.Fail(http.StatusInternalServerError, 50000, "audit write failed"), nil
	}
	return response.OK(map[string]any{"id": id}), nil
}

type auditIngestBody struct {
	OccurredAt *time.Time      `json:"occurred_at"`
	TenantID   string          `json:"tenant_id"`
	AppID      string          `json:"app_id"`
	ActorType  string          `json:"actor_type"`
	ActorID    string          `json:"actor_id"`
	ActorIP    string          `json:"actor_ip"`
	Action     string          `json:"action"`
	TargetType string          `json:"target_type"`
	TargetID   string          `json:"target_id"`
	Result     string          `json:"result"`
	Reason     string          `json:"reason"`
	RequestID  string          `json:"request_id"`
	Metadata   json.RawMessage `json:"metadata"`
}

func (a *API) authenticateService(ctx context.Context, r *http.Request, scope string) (oauthservice.AccessToken, error) {
	header := r.Header.Get("Authorization")
	if !strings.HasPrefix(strings.ToLower(header), "bearer ") {
		return oauthservice.AccessToken{}, errUnauthorized
	}
	token, err := a.Tokens.VerifyAccessToken(ctx, strings.TrimSpace(header[len("Bearer "):]))
	if err != nil {
		return oauthservice.AccessToken{}, errUnauthorized
	}
	if token.SubjectType != "client" || !hasScope(token.Scope, scope) {
		return oauthservice.AccessToken{}, errForbidden
	}
	return token, nil
}

func (a *API) authenticateAdmin(ctx context.Context, r *http.Request) (oauthservice.AccessToken, error) {
	header := r.Header.Get("Authorization")
	if !strings.HasPrefix(strings.ToLower(header), "bearer ") {
		return oauthservice.AccessToken{}, errUnauthorized
	}
	token, err := a.Tokens.VerifyAccessToken(ctx, strings.TrimSpace(header[len("Bearer "):]))
	if err != nil {
		return oauthservice.AccessToken{}, errUnauthorized
	}
	if token.SubjectType != "user" || !hasScope(token.Scope, "iam.admin") {
		return oauthservice.AccessToken{}, errForbidden
	}
	return token, nil
}

var (
	errUnauthorized = errors.New("unauthorized")
	errForbidden    = errors.New("forbidden")
)

func (a *API) fail(err error) core.Reply {
	switch {
	case errors.Is(err, errUnauthorized):
		return response.Fail(http.StatusUnauthorized, 40100, "未认证或令牌无效")
	case errors.Is(err, errForbidden):
		return response.Fail(http.StatusForbidden, 40300, "无权限执行该操作")
	default:
		return response.Fail(http.StatusForbidden, 40300, "无权限执行该操作")
	}
}

func rawRequest(invocation core.Invocation) (*http.Request, error) {
	value, ok := invocation.Attributes["api.request"]
	if !ok {
		return nil, errors.New("http request is unavailable")
	}
	r, ok := value.(*http.Request)
	if !ok || r == nil {
		return nil, errors.New("http request is unavailable")
	}
	return r, nil
}

func hasScope(scope, wanted string) bool {
	for _, item := range strings.Fields(scope) {
		if item == wanted {
			return true
		}
	}
	return false
}

func auditEventResponse(event auditdomain.AuditEvent) map[string]any {
	var metadata any
	if len(event.Metadata) > 0 {
		metadata = json.RawMessage(event.Metadata)
	}
	return map[string]any{
		"id": event.ID, "occurred_at": event.OccurredAt, "tenant_id": nullableString(event.TenantID),
		"app_id": nullableString(event.AppID), "actor_type": event.ActorType,
		"actor_id": nullableString(event.ActorID), "actor_ip": nullableString(event.ActorIP),
		"action": event.Action, "target_type": nullableString(event.TargetType),
		"target_id": nullableString(event.TargetID), "result": event.Result,
		"reason": nullableString(event.Reason), "request_id": nullableString(event.RequestID),
		"metadata": metadata,
	}
}

func nullableString(value string) any {
	if value == "" {
		return nil
	}
	return value
}
