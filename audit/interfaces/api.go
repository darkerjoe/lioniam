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
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/darkerjoe/liongo/core"
	auditdomain "github.com/darkerjoe/lioniam/audit/domain"
	auditservice "github.com/darkerjoe/lioniam/audit/service"
	oauthservice "github.com/darkerjoe/lioniam/oauth/service"
	"github.com/darkerjoe/lioniam/platform/response"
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
