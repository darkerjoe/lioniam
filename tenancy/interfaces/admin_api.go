// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Admin API：租户、成员与邀请管理（M4）
// +----------------------------------------------------------------------
package interfaces

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/darkerjoe/liongo/core"
	ddquery "github.com/darkerjoe/liongo/ddd/application/query"
	oauthservice "github.com/darkerjoe/lioniam/oauth/service"
	"github.com/darkerjoe/lioniam/platform/response"
	tenancydomain "github.com/darkerjoe/lioniam/tenancy/domain"
	tenancyservice "github.com/darkerjoe/lioniam/tenancy/service"
)

type TokenVerifier interface {
	VerifyAccessToken(ctx context.Context, raw string) (oauthservice.AccessToken, error)
}

type PermissionChecker interface {
	CheckPlatformAdmin(ctx context.Context, userID string) error
	CheckTenantPermission(ctx context.Context, userID, tenantID, permissionKey string) error
}

type API struct {
	Service *tenancyservice.Service
	Queries *ddquery.Dispatcher
	Authz   PermissionChecker
	Tokens  TokenVerifier
}

type tenantCreateBody struct {
	Name     string          `json:"name"`
	Slug     string          `json:"slug"`
	Settings json.RawMessage `json:"settings"`
}

type tenantUpdateBody struct {
	Name     *string         `json:"name"`
	Settings json.RawMessage `json:"settings"`
	Status   *string         `json:"status"`
}

type memberAddBody struct {
	UserID  string   `json:"user_id"`
	Email   string   `json:"email"`
	RoleIDs []string `json:"role_ids"`
}

type memberUpdateBody struct {
	Status  *string   `json:"status"`
	RoleIDs *[]string `json:"role_ids"`
}

type invitationCreateBody struct {
	Email     string   `json:"email"`
	RoleIDs   []string `json:"role_ids"`
	ExpiresIn int32    `json:"expires_in"`
}

func (a *API) AdminTenantsCollection(ctx context.Context, invocation core.Invocation) (core.Reply, error) {
	if a.Service == nil || a.Tokens == nil || a.Authz == nil {
		return response.Fail(http.StatusServiceUnavailable, 50300, "tenancy service unavailable"), nil
	}
	r, err := rawRequest(invocation)
	if err != nil {
		return response.Fail(http.StatusBadRequest, 40000, err.Error()), nil
	}
	access, err := a.authenticateAdmin(ctx, r)
	if err != nil {
		return a.fail(err), nil
	}
	if err := a.Authz.CheckPlatformAdmin(ctx, access.SubjectID); err != nil {
		return a.fail(err), nil
	}
	switch r.Method {
	case http.MethodGet:
		page, size, err := parsePagination(r)
		if err != nil {
			return response.Fail(http.StatusBadRequest, 40000, err.Error()), nil
		}
		if a.Queries != nil {
			result, queryErr := ddquery.DispatchTyped[tenancyservice.ListTenantsQuery, tenancyservice.ListTenantsResult](ctx, a.Queries, tenancyservice.ListTenantsQuery{
				Status: r.URL.Query().Get("status"), Limit: size, Offset: (page - 1) * size,
			})
			if queryErr != nil {
				return a.fail(queryErr), nil
			}
			return pageReply(result.Items, page, size, result.Total), nil
		}
		tenants, total, err := a.Service.ListTenants(ctx, r.URL.Query().Get("status"), size, (page-1)*size)
		if err != nil {
			return a.fail(err), nil
		}
		items := make([]map[string]any, 0, len(tenants))
		for _, tenant := range tenants {
			items = append(items, tenantResponse(tenant))
		}
		return pageReply(items, page, size, total), nil
	case http.MethodPost:
		var body tenantCreateBody
		if err := decodeRequiredJSON(r, &body); err != nil {
			return response.Fail(http.StatusBadRequest, 40000, "invalid request body"), nil
		}
		if len(body.Settings) > 0 {
			return response.Fail(http.StatusBadRequest, 40000, "tenant settings are not supported"), nil
		}
		tenant, err := a.Service.CreateTenant(ctx, tenancyservice.CreateTenantInput{
			Name: body.Name, Slug: body.Slug, ActorUserID: access.SubjectID,
		})
		if err != nil {
			return a.fail(err), nil
		}
		return response.OK(tenantResponse(tenant)), nil
	default:
		return response.Fail(http.StatusMethodNotAllowed, 40500, "method not allowed"), nil
	}
}

func (a *API) AdminTenantItem(ctx context.Context, invocation core.Invocation) (core.Reply, error) {
	if a.Service == nil || a.Tokens == nil || a.Authz == nil {
		return response.Fail(http.StatusServiceUnavailable, 50300, "tenancy service unavailable"), nil
	}
	r, err := rawRequest(invocation)
	if err != nil {
		return response.Fail(http.StatusBadRequest, 40000, err.Error()), nil
	}
	access, err := a.authenticateAdmin(ctx, r)
	if err != nil {
		return a.fail(err), nil
	}
	tenantID := pathParam(invocation, "tenant_id")
	switch r.Method {
	case http.MethodGet:
		if err := a.Authz.CheckTenantPermission(ctx, access.SubjectID, tenantID, "iam.member.manage"); err != nil {
			return a.fail(err), nil
		}
		tenant, err := a.Service.GetTenant(ctx, tenantID)
		if err != nil {
			return a.fail(err), nil
		}
		return response.OK(tenantResponse(tenant)), nil
	case http.MethodPatch:
		if err := a.Authz.CheckPlatformAdmin(ctx, access.SubjectID); err != nil {
			return a.fail(err), nil
		}
		var body tenantUpdateBody
		if err := decodeRequiredJSON(r, &body); err != nil {
			return response.Fail(http.StatusBadRequest, 40000, "invalid request body"), nil
		}
		if len(body.Settings) > 0 {
			return response.Fail(http.StatusBadRequest, 40000, "tenant settings are not supported"), nil
		}
		tenant, err := a.Service.UpdateTenant(ctx, tenantID, tenancyservice.UpdateTenantInput{
			Name: body.Name, Status: body.Status, ActorUserID: access.SubjectID,
		})
		if err != nil {
			return a.fail(err), nil
		}
		return response.OK(tenantResponse(tenant)), nil
	default:
		return response.Fail(http.StatusMethodNotAllowed, 40500, "method not allowed"), nil
	}
}

func (a *API) AdminMembersCollection(ctx context.Context, invocation core.Invocation) (core.Reply, error) {
	if a.Service == nil || a.Tokens == nil || a.Authz == nil {
		return response.Fail(http.StatusServiceUnavailable, 50300, "tenancy service unavailable"), nil
	}
	r, err := rawRequest(invocation)
	if err != nil {
		return response.Fail(http.StatusBadRequest, 40000, err.Error()), nil
	}
	access, err := a.authenticateAdmin(ctx, r)
	if err != nil {
		return a.fail(err), nil
	}
	tenantID := pathParam(invocation, "tenant_id")
	if err := a.Authz.CheckTenantPermission(ctx, access.SubjectID, tenantID, "iam.member.manage"); err != nil {
		return a.fail(err), nil
	}
	switch r.Method {
	case http.MethodGet:
		page, size, err := parsePagination(r)
		if err != nil {
			return response.Fail(http.StatusBadRequest, 40000, err.Error()), nil
		}
		if a.Queries != nil {
			if err := a.Authz.CheckTenantPermission(ctx, access.SubjectID, tenantID, "iam.member.manage"); err != nil {
				return a.fail(err), nil
			}
			result, queryErr := ddquery.DispatchTyped[tenancyservice.ListMembersQuery, tenancyservice.ListMembersResult](ctx, a.Queries, tenancyservice.ListMembersQuery{
				TenantID: tenantID, Limit: size, Offset: (page - 1) * size,
			})
			if queryErr != nil {
				return a.fail(queryErr), nil
			}
			return pageReply(result.Items, page, size, result.Total), nil
		}
		members, total, err := a.Service.ListMembers(ctx, tenantID, size, (page-1)*size)
		if err != nil {
			return a.fail(err), nil
		}
		items := make([]map[string]any, 0, len(members))
		for _, member := range members {
			items = append(items, memberResponse(member))
		}
		return pageReply(items, page, size, total), nil
	case http.MethodPost:
		var body memberAddBody
		if err := decodeRequiredJSON(r, &body); err != nil {
			return response.Fail(http.StatusBadRequest, 40000, "invalid request body"), nil
		}
		member, err := a.Service.AddMember(ctx, tenancyservice.AddMemberInput{
			TenantID: tenantID, UserID: body.UserID, Email: body.Email, RoleIDs: body.RoleIDs,
			ActorUserID: access.SubjectID,
		})
		if err != nil {
			return a.fail(err), nil
		}
		return response.OK(memberResponse(member)), nil
	default:
		return response.Fail(http.StatusMethodNotAllowed, 40500, "method not allowed"), nil
	}
}

func (a *API) AdminMemberItem(ctx context.Context, invocation core.Invocation) (core.Reply, error) {
	if a.Service == nil || a.Tokens == nil || a.Authz == nil {
		return response.Fail(http.StatusServiceUnavailable, 50300, "tenancy service unavailable"), nil
	}
	r, err := rawRequest(invocation)
	if err != nil {
		return response.Fail(http.StatusBadRequest, 40000, err.Error()), nil
	}
	access, err := a.authenticateAdmin(ctx, r)
	if err != nil {
		return a.fail(err), nil
	}
	tenantID := pathParam(invocation, "tenant_id")
	userID := pathParam(invocation, "user_id")
	if err := a.Authz.CheckTenantPermission(ctx, access.SubjectID, tenantID, "iam.member.manage"); err != nil {
		return a.fail(err), nil
	}
	switch r.Method {
	case http.MethodPatch:
		var body memberUpdateBody
		if err := decodeRequiredJSON(r, &body); err != nil {
			return response.Fail(http.StatusBadRequest, 40000, "invalid request body"), nil
		}
		member, err := a.Service.UpdateMember(ctx, tenancyservice.UpdateMemberInput{
			TenantID: tenantID, UserID: userID, Status: body.Status, RoleIDs: body.RoleIDs,
			ActorUserID: access.SubjectID,
		})
		if err != nil {
			return a.fail(err), nil
		}
		return response.OK(memberResponse(member)), nil
	case http.MethodDelete:
		if err := a.Service.RemoveMember(ctx, tenantID, userID, access.SubjectID); err != nil {
			return a.fail(err), nil
		}
		return response.OK(map[string]any{}), nil
	default:
		return response.Fail(http.StatusMethodNotAllowed, 40500, "method not allowed"), nil
	}
}

func (a *API) AdminInvitationsCollection(ctx context.Context, invocation core.Invocation) (core.Reply, error) {
	if a.Service == nil || a.Tokens == nil || a.Authz == nil {
		return response.Fail(http.StatusServiceUnavailable, 50300, "tenancy service unavailable"), nil
	}
	r, err := rawRequest(invocation)
	if err != nil {
		return response.Fail(http.StatusBadRequest, 40000, err.Error()), nil
	}
	access, err := a.authenticateAdmin(ctx, r)
	if err != nil {
		return a.fail(err), nil
	}
	tenantID := pathParam(invocation, "tenant_id")
	if err := a.Authz.CheckTenantPermission(ctx, access.SubjectID, tenantID, "iam.member.manage"); err != nil {
		return a.fail(err), nil
	}
	switch r.Method {
	case http.MethodGet:
		page, size, err := parsePagination(r)
		if err != nil {
			return response.Fail(http.StatusBadRequest, 40000, err.Error()), nil
		}
		if a.Queries != nil {
			if err := a.Authz.CheckTenantPermission(ctx, access.SubjectID, tenantID, "iam.member.manage"); err != nil {
				return a.fail(err), nil
			}
			result, queryErr := ddquery.DispatchTyped[tenancyservice.ListInvitationsQuery, tenancyservice.ListInvitationsResult](ctx, a.Queries, tenancyservice.ListInvitationsQuery{
				TenantID: tenantID, Status: r.URL.Query().Get("status"), Limit: size, Offset: (page - 1) * size,
			})
			if queryErr != nil {
				return a.fail(queryErr), nil
			}
			return pageReply(result.Items, page, size, result.Total), nil
		}
		invitations, total, err := a.Service.ListInvitations(ctx, tenantID, r.URL.Query().Get("status"), size, (page-1)*size)
		if err != nil {
			return a.fail(err), nil
		}
		items := make([]map[string]any, 0, len(invitations))
		for _, invitation := range invitations {
			items = append(items, invitationResponse(invitation))
		}
		return pageReply(items, page, size, total), nil
	case http.MethodPost:
		var body invitationCreateBody
		if err := decodeRequiredJSON(r, &body); err != nil {
			return response.Fail(http.StatusBadRequest, 40000, "invalid request body"), nil
		}
		ttl := time.Duration(body.ExpiresIn) * time.Second
		result, err := a.Service.Invite(ctx, tenancyservice.InviteInput{
			TenantID: tenantID, Email: body.Email, InvitedByUserID: access.SubjectID,
			RoleIDs: body.RoleIDs, ExpiresIn: ttl,
		})
		if err != nil {
			return a.fail(err), nil
		}
		invitation, err := a.Service.GetInvitation(ctx, tenantID, result.InvitationID)
		if err != nil {
			return a.fail(err), nil
		}
		return response.OK(map[string]any{
			"invitation_id": invitation.ID, "invitation": invitationResponse(invitation),
		}), nil
	default:
		return response.Fail(http.StatusMethodNotAllowed, 40500, "method not allowed"), nil
	}
}

func (a *API) AdminInvitationRevoke(ctx context.Context, invocation core.Invocation) (core.Reply, error) {
	if a.Service == nil || a.Tokens == nil || a.Authz == nil {
		return response.Fail(http.StatusServiceUnavailable, 50300, "tenancy service unavailable"), nil
	}
	r, err := rawRequest(invocation)
	if err != nil {
		return response.Fail(http.StatusBadRequest, 40000, err.Error()), nil
	}
	access, err := a.authenticateAdmin(ctx, r)
	if err != nil {
		return a.fail(err), nil
	}
	tenantID := pathParam(invocation, "tenant_id")
	if err := a.Authz.CheckTenantPermission(ctx, access.SubjectID, tenantID, "iam.member.manage"); err != nil {
		return a.fail(err), nil
	}
	if _, err := a.Service.RevokeInvitation(ctx, tenantID, pathParam(invocation, "invitation_id"), access.SubjectID); err != nil {
		return a.fail(err), nil
	}
	return response.OK(map[string]any{}), nil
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
	if reply, ok := response.FailDomain(err); ok {
		return reply
	}
	switch {
	case errors.Is(err, errUnauthorized):
		return response.Fail(http.StatusUnauthorized, 40100, "未认证或令牌无效")
	case errors.Is(err, errForbidden):
		return response.Fail(http.StatusForbidden, 40300, "无权限执行该操作")
	case errors.Is(err, tenancydomain.ErrNotFound):
		return response.Fail(http.StatusNotFound, 40400, "资源不存在")
	case errors.Is(err, tenancydomain.ErrConflict):
		return response.Fail(http.StatusConflict, 44003, "资源状态冲突")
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

func pathParam(invocation core.Invocation, name string) string {
	if params, ok := invocation.Payload.(map[string]string); ok {
		return params[name]
	}
	return ""
}

func decodeRequiredJSON(r *http.Request, target any) error {
	return json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(target)
}

func parsePagination(r *http.Request) (int, int, error) {
	page, size := 1, 20
	if value := strings.TrimSpace(r.URL.Query().Get("page")); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed < 1 {
			return 0, 0, errors.New("invalid page")
		}
		page = parsed
	}
	if value := strings.TrimSpace(r.URL.Query().Get("size")); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed < 1 || parsed > 100 {
			return 0, 0, errors.New("invalid size")
		}
		size = parsed
	}
	return page, size, nil
}

func pageReply(items any, page, size int, total int64) core.Reply {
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

func tenantResponse(tenant tenancydomain.Tenant) map[string]any {
	return map[string]any{
		"id": tenant.ID(), "name": tenant.Name(), "slug": tenant.Slug(), "status": tenant.Status(),
		"created_at": tenant.CreatedAt(), "updated_at": tenant.UpdatedAt(),
		"deleted_at": tenant.DeletedAt(),
	}
}

func memberResponse(member tenancydomain.MemberView) map[string]any {
	user := map[string]any{
		"id": member.User.ID, "email": member.User.Email,
		"display_name": member.User.DisplayName, "status": member.User.Status,
	}
	return map[string]any{
		"id": member.ID, "tenant_id": member.TenantID, "user_id": member.UserID, "user": user,
		"status": member.Status, "is_home": member.IsHome, "joined_at": member.JoinedAt,
		"created_at": member.CreatedAt, "updated_at": member.UpdatedAt,
	}
}

func invitationResponse(invitation tenancydomain.InvitationView) map[string]any {
	return map[string]any{
		"id": invitation.ID, "tenant_id": invitation.TenantID, "email": invitation.Email,
		"status": invitation.Status, "invited_by_user_id": nullable(invitation.InvitedByUserID),
		"accepted_by_user_id": nullable(invitation.AcceptedByUserID), "role_ids": invitation.RoleIDs,
		"expires_at": invitation.ExpiresAt, "created_at": invitation.CreatedAt,
		"accepted_at": invitation.AcceptedAt, "revoked_at": invitation.RevokedAt,
	}
}

func nullable(value string) any {
	if value == "" {
		return nil
	}
	return value
}
