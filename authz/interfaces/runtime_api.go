// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Runtime API：Principal/授权判定/版本/资源 ACL（M4）
// +----------------------------------------------------------------------
package interfaces

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/darkerjoe/liongo/core"
	ddquery "github.com/darkerjoe/liongo/ddd/application/query"
	authzdomain "github.com/darkerjoe/lioniam/authz/domain"
	authzservice "github.com/darkerjoe/lioniam/authz/service"
	oauthservice "github.com/darkerjoe/lioniam/oauth/service"
	"github.com/darkerjoe/lioniam/platform/response"
)

type TokenVerifier interface {
	VerifyAccessToken(ctx context.Context, raw string) (oauthservice.AccessToken, error)
}

type API struct {
	Service *authzservice.Service
	Queries *ddquery.Dispatcher
	Tokens  TokenVerifier
}

type authorizeBody struct {
	TenantID string `json:"tenant_id"`
	Resource struct {
		Type       string         `json:"type"`
		ID         string         `json:"id"`
		Attributes map[string]any `json:"attributes"`
	} `json:"resource"`
	Action  string         `json:"action"`
	Context map[string]any `json:"context"`
}

type batchBody struct {
	Requests []authorizeBody `json:"requests"`
}

type resolveBody struct {
	TenantID string `json:"tenant_id"`
}

type grantBody struct {
	TenantID      string     `json:"tenant_id"`
	ResourceType  string     `json:"resource_type"`
	ResourceID    string     `json:"resource_id"`
	SubjectType   string     `json:"subject_type"`
	SubjectID     string     `json:"subject_id"`
	PermissionKey string     `json:"permission_key"`
	ExpiresAt     *time.Time `json:"expires_at"`
	ActingUserID  string     `json:"acting_user_id"`
}

func (a *API) Resolve(ctx context.Context, invocation core.Invocation) (core.Reply, error) {
	if a.Service == nil || a.Tokens == nil {
		return response.Fail(http.StatusServiceUnavailable, 50300, "authz service unavailable"), nil
	}
	r, err := rawRequest(invocation)
	if err != nil {
		return response.Fail(http.StatusBadRequest, 40000, err.Error()), nil
	}
	var body resolveBody
	if err := decodeOptionalJSON(r, &body); err != nil {
		return response.Fail(http.StatusBadRequest, 40000, "invalid request body"), nil
	}
	access, err := a.authenticate(ctx, r, "user")
	if err != nil {
		return a.fail(err), nil
	}
	principal, err := a.Service.ResolvePrincipal(ctx, access.SubjectID, body.TenantID)
	if err != nil {
		return a.fail(err), nil
	}
	return response.OK(principalResponse(principal)), nil
}

func (a *API) Authorize(ctx context.Context, invocation core.Invocation) (core.Reply, error) {
	if a.Service == nil || a.Tokens == nil {
		return response.Fail(http.StatusServiceUnavailable, 50300, "authz service unavailable"), nil
	}
	r, err := rawRequest(invocation)
	if err != nil {
		return response.Fail(http.StatusBadRequest, 40000, err.Error()), nil
	}
	access, err := a.authenticate(ctx, r, "user")
	if err != nil {
		return a.fail(err), nil
	}
	var body authorizeBody
	if err := decodeRequiredJSON(r, &body); err != nil {
		return response.Fail(http.StatusBadRequest, 40000, "invalid request body"), nil
	}
	decision, err := a.Service.Authorize(ctx, access.SubjectID, toAuthorizeRequest(body))
	if err != nil {
		return a.fail(err), nil
	}
	return response.OK(decisionResponse(decision)), nil
}

func (a *API) AuthorizeBatch(ctx context.Context, invocation core.Invocation) (core.Reply, error) {
	if a.Service == nil || a.Tokens == nil {
		return response.Fail(http.StatusServiceUnavailable, 50300, "authz service unavailable"), nil
	}
	r, err := rawRequest(invocation)
	if err != nil {
		return response.Fail(http.StatusBadRequest, 40000, err.Error()), nil
	}
	access, err := a.authenticate(ctx, r, "user")
	if err != nil {
		return a.fail(err), nil
	}
	var body batchBody
	if err := decodeRequiredJSON(r, &body); err != nil {
		return response.Fail(http.StatusBadRequest, 40000, "invalid request body"), nil
	}
	requests := make([]authzservice.AuthorizeRequest, 0, len(body.Requests))
	for _, item := range body.Requests {
		requests = append(requests, toAuthorizeRequest(item))
	}
	decisions, err := a.Service.AuthorizeBatch(ctx, access.SubjectID, requests)
	if err != nil {
		return a.fail(err), nil
	}
	items := make([]map[string]any, 0, len(decisions))
	for _, decision := range decisions {
		items = append(items, decisionResponse(decision))
	}
	return response.OK(map[string]any{"decisions": items}), nil
}

func (a *API) Revision(ctx context.Context, invocation core.Invocation) (core.Reply, error) {
	if a.Service == nil || a.Tokens == nil {
		return response.Fail(http.StatusServiceUnavailable, 50300, "authz service unavailable"), nil
	}
	r, err := rawRequest(invocation)
	if err != nil {
		return response.Fail(http.StatusBadRequest, 40000, err.Error()), nil
	}
	if _, err := a.authenticate(ctx, r, "user"); err != nil {
		return a.fail(err), nil
	}
	tenantID := strings.TrimSpace(r.URL.Query().Get("tenant_id"))
	version, err := a.Service.Revision(ctx, tenantID)
	if err != nil {
		return a.fail(err), nil
	}
	return response.OK(map[string]any{"tenant_id": tenantID, "policy_version": version}), nil
}

func (a *API) GrantsCollection(ctx context.Context, invocation core.Invocation) (core.Reply, error) {
	if a.Service == nil || a.Tokens == nil {
		return response.Fail(http.StatusServiceUnavailable, 50300, "authz service unavailable"), nil
	}
	r, err := rawRequest(invocation)
	if err != nil {
		return response.Fail(http.StatusBadRequest, 40000, err.Error()), nil
	}
	access, err := a.authenticate(ctx, r, "service")
	if err != nil {
		return a.fail(err), nil
	}
	switch r.Method {
	case http.MethodPost:
		var body grantBody
		if err := decodeRequiredJSON(r, &body); err != nil {
			return response.Fail(http.StatusBadRequest, 40000, "invalid request body"), nil
		}
		grant, err := a.Service.CreateGrant(ctx, access.ClientID, authzservice.GrantInput{
			TenantID: body.TenantID, ResourceType: body.ResourceType, ResourceID: body.ResourceID,
			SubjectType: body.SubjectType, SubjectID: body.SubjectID, PermissionKey: body.PermissionKey,
			ExpiresAt: body.ExpiresAt, ActingUserID: body.ActingUserID,
		})
		if err != nil {
			return a.fail(err), nil
		}
		return response.OK(grantResponse(grant)), nil
	case http.MethodGet:
		filter := authzdomain.GrantFilter{
			TenantID: r.URL.Query().Get("tenant_id"), ResourceType: r.URL.Query().Get("resource_type"),
			ResourceID: r.URL.Query().Get("resource_id"),
		}
		grants, err := a.Service.ListGrants(ctx, access.ClientID, filter)
		if err != nil {
			return a.fail(err), nil
		}
		items := make([]map[string]any, 0, len(grants))
		for _, grant := range grants {
			items = append(items, grantResponse(grant))
		}
		return response.OK(items), nil
	default:
		return response.Fail(http.StatusMethodNotAllowed, 40500, "method not allowed"), nil
	}
}

func (a *API) DeleteGrant(ctx context.Context, invocation core.Invocation) (core.Reply, error) {
	if a.Service == nil || a.Tokens == nil {
		return response.Fail(http.StatusServiceUnavailable, 50300, "authz service unavailable"), nil
	}
	r, err := rawRequest(invocation)
	if err != nil {
		return response.Fail(http.StatusBadRequest, 40000, err.Error()), nil
	}
	access, err := a.authenticate(ctx, r, "service")
	if err != nil {
		return a.fail(err), nil
	}
	grantID := pathParam(invocation, "grant_id")
	if grantID == "" {
		return response.Fail(http.StatusBadRequest, 40000, "grant_id is required"), nil
	}
	if err := a.Service.DeleteGrant(ctx, access.ClientID, grantID); err != nil {
		return a.fail(err), nil
	}
	return response.OK(map[string]any{}), nil
}

func (a *API) authenticate(ctx context.Context, r *http.Request, subjectType string) (oauthservice.AccessToken, error) {
	header := r.Header.Get("Authorization")
	if !strings.HasPrefix(strings.ToLower(header), "bearer ") {
		return oauthservice.AccessToken{}, errUnauthorized
	}
	token, err := a.Tokens.VerifyAccessToken(ctx, strings.TrimSpace(header[len("Bearer "):]))
	if err != nil {
		return oauthservice.AccessToken{}, errUnauthorized
	}
	if !hasScope(token.Scope, "iam.runtime") || token.SubjectType != subjectType {
		return oauthservice.AccessToken{}, errForbidden
	}
	return token, nil
}

var (
	errUnauthorized = errors.New("unauthorized")
	errForbidden    = errors.New("forbidden")
)

func (a *API) fail(err error) core.Reply {
	if reply, ok := response.FailDomain(err); ok {
		return reply
	}
	switch {
	case errors.Is(err, errUnauthorized):
		return response.Fail(http.StatusUnauthorized, 40100, "未认证或令牌无效")
	case errors.Is(err, errForbidden):
		return response.Fail(http.StatusForbidden, 40300, "无权限执行该操作")
	case errors.Is(err, authzdomain.ErrUserInactive):
		return response.Fail(http.StatusForbidden, 41002, "账号未激活或已禁用")
	case errors.Is(err, authzdomain.ErrTenantUnavailable):
		return response.Fail(http.StatusForbidden, 42001, "租户不存在或不可用")
	case errors.Is(err, authzdomain.ErrTenantForbidden):
		return response.Fail(http.StatusForbidden, 42002, "不允许的租户上下文")
	case errors.Is(err, authzdomain.ErrPermissionNotFound), errors.Is(err, authzdomain.ErrResourceTypeMismatch):
		return response.Fail(http.StatusBadRequest, 43005, "权限键或资源类型未登记")
	case errors.Is(err, authzdomain.ErrGrantNotFound):
		return response.Fail(http.StatusNotFound, 44004, "资源授权不存在或参数不匹配")
	case errors.Is(err, authzdomain.ErrGrantConflict), errors.Is(err, authzdomain.ErrConflict):
		return response.Fail(http.StatusConflict, 44003, "资源已存在或冲突")
	case errors.Is(err, authzdomain.ErrForbidden):
		return response.Fail(http.StatusForbidden, 40300, "无权限执行该操作")
	case errors.Is(err, authzdomain.ErrNotFound):
		return response.Fail(http.StatusNotFound, 40400, "资源不存在")
	default:
		return response.Fail(http.StatusBadRequest, 40000, "请求参数无效")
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

func pathParam(invocation core.Invocation, name string) string {
	if params, ok := invocation.Payload.(map[string]string); ok {
		return params[name]
	}
	return ""
}

func decodeRequiredJSON(r *http.Request, target any) error {
	decoder := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	if err := decoder.Decode(target); err != nil {
		return err
	}
	return nil
}

func decodeOptionalJSON(r *http.Request, target any) error {
	decoder := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	if err := decoder.Decode(target); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}

func toAuthorizeRequest(body authorizeBody) authzservice.AuthorizeRequest {
	return authzservice.AuthorizeRequest{
		TenantID: body.TenantID, ResourceType: body.Resource.Type, ResourceID: body.Resource.ID,
		Action: body.Action, Context: body.Context,
	}
}

func hasScope(scope, wanted string) bool {
	for _, item := range strings.Fields(scope) {
		if item == wanted {
			return true
		}
	}
	return false
}

func principalResponse(principal authzdomain.Principal) map[string]any {
	tenantIDs := principal.TenantIDs
	if tenantIDs == nil {
		tenantIDs = []string{}
	}
	attributes := principal.Attributes
	if attributes == nil {
		attributes = map[string]any{}
	}
	return map[string]any{
		"user_id": principal.UserID, "subject_id": principal.SubjectID, "subject_type": principal.SubjectType,
		"display_name": principal.DisplayName, "email": principal.Email, "email_verified": principal.EmailVerified,
		"tenant_ids": tenantIDs, "home_tenant_id": principal.HomeTenantID,
		"platform_admin": principal.PlatformAdmin, "attributes": attributes,
	}
}

func decisionResponse(decision authzdomain.Decision) map[string]any {
	ownerIDs := decision.Scope.OwnerIDs
	if ownerIDs == nil {
		ownerIDs = []string{}
	}
	resourceIDs := decision.Scope.ResourceIDs
	if resourceIDs == nil {
		resourceIDs = []string{}
	}
	result := map[string]any{
		"allow": decision.Allow, "reason": decision.Reason, "policy_version": decision.PolicyVersion,
		"scope": map[string]any{
			"tenant_id": decision.Scope.TenantID, "owner_ids": ownerIDs,
			"resource_ids": resourceIDs, "row_filter": decision.Scope.RowFilter,
		},
	}
	if len(decision.Fields) > 0 {
		result["fields"] = decision.Fields
	}
	return result
}

func grantResponse(grant authzdomain.ResourceGrant) map[string]any {
	var grantedBy any
	if grant.GrantedByUserID != "" {
		grantedBy = grant.GrantedByUserID
	}
	return map[string]any{
		"id": grant.ID, "tenant_id": grant.TenantID, "resource_type": grant.ResourceType,
		"resource_id": grant.ResourceID, "subject_type": grant.SubjectType, "subject_id": grant.SubjectID,
		"permission_key": grant.PermissionKey, "granted_by_user_id": grantedBy,
		"expires_at": grant.ExpiresAt, "created_at": grant.CreatedAt,
	}
}
