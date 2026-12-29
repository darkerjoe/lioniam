// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Admin API：用户与注册申请管理（M4）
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

	"github.com/darkerjoe/liongo/core"
	ddquery "github.com/darkerjoe/liongo/ddd/application/query"
	identitydomain "github.com/darkerjoe/lioniam/identity/domain"
	identityservice "github.com/darkerjoe/lioniam/identity/service"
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
	Service   *identityservice.AuthService
	Providers *identityservice.AuthProviderService
	Queries   *ddquery.Dispatcher
	Authz     PermissionChecker
	Tokens    TokenVerifier
}

type registrationApproveBody struct {
	TenantID string   `json:"tenant_id"`
	RoleIDs  []string `json:"role_ids"`
	Note     string   `json:"note"`
}

type registrationRejectBody struct {
	Reason string `json:"reason"`
}

type userProfileBody struct {
	DisplayName   *string         `json:"display_name"`
	Locale        *string         `json:"locale"`
	Timezone      *string         `json:"timezone"`
	ProfileClaims json.RawMessage `json:"profile_claims"`
}

func (a *API) AdminUsersCollection(ctx context.Context, invocation core.Invocation) (core.Reply, error) {
	if a.Service == nil || a.Tokens == nil || a.Authz == nil {
		return response.Fail(http.StatusServiceUnavailable, 50300, "identity service unavailable"), nil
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
	if r.Method != http.MethodGet {
		return response.Fail(http.StatusMethodNotAllowed, 40500, "method not allowed"), nil
	}
	page, size, err := parsePagination(r)
	if err != nil {
		return response.Fail(http.StatusBadRequest, 40000, err.Error()), nil
	}
	if a.Queries != nil {
		result, queryErr := ddquery.DispatchTyped[identityservice.ListUsersQuery, identityservice.ListUsersResult](ctx, a.Queries, identityservice.ListUsersQuery{
			Search: r.URL.Query().Get("query"), Status: r.URL.Query().Get("status"),
			Limit: size, Offset: (page - 1) * size,
		})
		if queryErr != nil {
			return a.fail(queryErr), nil
		}
		return pageReply(result.Items, page, size, result.Total), nil
	}
	users, total, err := a.Service.ListUsers(ctx, r.URL.Query().Get("query"), r.URL.Query().Get("status"), size, (page-1)*size)
	if err != nil {
		return a.fail(err), nil
	}
	items := make([]map[string]any, 0, len(users))
	for _, user := range users {
		items = append(items, userResponse(user))
	}
	return pageReply(items, page, size, total), nil
}

func (a *API) AdminUserItem(ctx context.Context, invocation core.Invocation) (core.Reply, error) {
	if a.Service == nil || a.Tokens == nil || a.Authz == nil {
		return response.Fail(http.StatusServiceUnavailable, 50300, "identity service unavailable"), nil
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
	userID := pathParam(invocation, "user_id")
	if r.Method == http.MethodPatch {
		var body userProfileBody
		if err := decodeRequiredJSON(r, &body); err != nil {
			return response.Fail(http.StatusBadRequest, 40000, "invalid request body"), nil
		}
		user, err := a.Service.UpdateUserProfile(ctx, userID, access.SubjectID, identityservice.UpdateUserProfileInput{
			DisplayName: body.DisplayName, Locale: body.Locale, Timezone: body.Timezone,
			ProfileClaims: body.ProfileClaims,
		})
		if err != nil {
			return a.fail(err), nil
		}
		return response.OK(userResponse(user)), nil
	}
	user, err := a.Service.GetUser(ctx, userID)
	if err != nil {
		return a.fail(err), nil
	}
	return response.OK(userResponse(user)), nil
}

func (a *API) AdminUserDisable(ctx context.Context, invocation core.Invocation) (core.Reply, error) {
	return a.changeUserState(ctx, invocation, "disable")
}

func (a *API) AdminUserEnable(ctx context.Context, invocation core.Invocation) (core.Reply, error) {
	return a.changeUserState(ctx, invocation, "enable")
}

func (a *API) AdminUserDelete(ctx context.Context, invocation core.Invocation) (core.Reply, error) {
	return a.changeUserState(ctx, invocation, "delete")
}

func (a *API) changeUserState(ctx context.Context, invocation core.Invocation, action string) (core.Reply, error) {
	if a.Service == nil || a.Tokens == nil || a.Authz == nil {
		return response.Fail(http.StatusServiceUnavailable, 50300, "identity service unavailable"), nil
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
	userID := pathParam(invocation, "user_id")
	switch action {
	case "disable":
		err = a.Service.DisableUser(ctx, userID, access.SubjectID)
	case "enable":
		err = a.Service.EnableUser(ctx, userID, access.SubjectID)
	default:
		err = a.Service.RequestUserDeletion(ctx, userID, access.SubjectID)
	}
	if err != nil {
		return a.fail(err), nil
	}
	user, err := a.Service.GetUser(ctx, userID)
	if err != nil {
		return a.fail(err), nil
	}
	return response.OK(userResponse(user)), nil
}

func (a *API) AdminRegistrationRequests(ctx context.Context, invocation core.Invocation) (core.Reply, error) {
	if a.Service == nil || a.Tokens == nil || a.Authz == nil {
		return response.Fail(http.StatusServiceUnavailable, 50300, "identity service unavailable"), nil
	}
	r, err := rawRequest(invocation)
	if err != nil {
		return response.Fail(http.StatusBadRequest, 40000, err.Error()), nil
	}
	access, err := a.authenticateAdmin(ctx, r)
	if err != nil {
		return a.fail(err), nil
	}
	if r.Method != http.MethodGet {
		return response.Fail(http.StatusMethodNotAllowed, 40500, "method not allowed"), nil
	}
	tenantID := strings.TrimSpace(r.URL.Query().Get("tenant_id"))
	if tenantID != "" {
		if err := a.Authz.CheckTenantPermission(ctx, access.SubjectID, tenantID, "iam.registration.review"); err != nil {
			return a.fail(err), nil
		}
	} else if err := a.Authz.CheckPlatformAdmin(ctx, access.SubjectID); err != nil {
		return a.fail(err), nil
	}
	page, size, err := parsePagination(r)
	if err != nil {
		return response.Fail(http.StatusBadRequest, 40000, err.Error()), nil
	}
	if a.Queries != nil {
		result, queryErr := ddquery.DispatchTyped[identityservice.ListRegistrationRequestsQuery, identityservice.ListRegistrationRequestsResult](ctx, a.Queries, identityservice.ListRegistrationRequestsQuery{
			Status: r.URL.Query().Get("status"), TenantID: tenantID, Limit: size, Offset: (page - 1) * size,
		})
		if queryErr != nil {
			return a.fail(queryErr), nil
		}
		return pageReply(result.Items, page, size, result.Total), nil
	}
	requests, total, err := a.Service.ListRegistrationRequests(ctx, r.URL.Query().Get("status"), tenantID, size, (page-1)*size)
	if err != nil {
		return a.fail(err), nil
	}
	items := make([]map[string]any, 0, len(requests))
	for _, request := range requests {
		items = append(items, registrationResponse(request))
	}
	return pageReply(items, page, size, total), nil
}

func (a *API) AdminRegistrationRequestItem(ctx context.Context, invocation core.Invocation) (core.Reply, error) {
	if a.Service == nil || a.Tokens == nil || a.Authz == nil {
		return response.Fail(http.StatusServiceUnavailable, 50300, "identity service unavailable"), nil
	}
	r, err := rawRequest(invocation)
	if err != nil {
		return response.Fail(http.StatusBadRequest, 40000, err.Error()), nil
	}
	access, err := a.authenticateAdmin(ctx, r)
	if err != nil {
		return a.fail(err), nil
	}
	request, err := a.Service.GetRegistrationRequest(ctx, pathParam(invocation, "request_id"))
	if err != nil {
		return a.fail(err), nil
	}
	if err := a.requireRegistrationReview(ctx, access.SubjectID, &request, ""); err != nil {
		return a.fail(err), nil
	}
	return response.OK(registrationResponse(request)), nil
}

func (a *API) AdminApproveRegistration(ctx context.Context, invocation core.Invocation) (core.Reply, error) {
	if a.Service == nil || a.Tokens == nil || a.Authz == nil {
		return response.Fail(http.StatusServiceUnavailable, 50300, "identity service unavailable"), nil
	}
	r, err := rawRequest(invocation)
	if err != nil {
		return response.Fail(http.StatusBadRequest, 40000, err.Error()), nil
	}
	access, err := a.authenticateAdmin(ctx, r)
	if err != nil {
		return a.fail(err), nil
	}
	var body registrationApproveBody
	if err := decodeRequiredJSON(r, &body); err != nil {
		return response.Fail(http.StatusBadRequest, 40000, "invalid request body"), nil
	}
	request, err := a.Service.GetRegistrationRequest(ctx, pathParam(invocation, "request_id"))
	if err != nil {
		return a.fail(err), nil
	}
	if err := a.requireRegistrationReview(ctx, access.SubjectID, &request, body.TenantID); err != nil {
		return a.fail(err), nil
	}
	if _, err := a.Service.ApproveRegistration(ctx, identityservice.ApproveRegistrationInput{
		RequestID: request.ID, ReviewerUserID: access.SubjectID, TenantID: body.TenantID,
		RoleIDs: body.RoleIDs, Note: body.Note,
	}); err != nil {
		return a.fail(err), nil
	}
	updated, err := a.Service.GetRegistrationRequest(ctx, request.ID)
	if err != nil {
		return a.fail(err), nil
	}
	return response.OK(registrationResponse(updated)), nil
}

func (a *API) AdminRejectRegistration(ctx context.Context, invocation core.Invocation) (core.Reply, error) {
	if a.Service == nil || a.Tokens == nil || a.Authz == nil {
		return response.Fail(http.StatusServiceUnavailable, 50300, "identity service unavailable"), nil
	}
	r, err := rawRequest(invocation)
	if err != nil {
		return response.Fail(http.StatusBadRequest, 40000, err.Error()), nil
	}
	access, err := a.authenticateAdmin(ctx, r)
	if err != nil {
		return a.fail(err), nil
	}
	var body registrationRejectBody
	if err := decodeRequiredJSON(r, &body); err != nil {
		return response.Fail(http.StatusBadRequest, 40000, "invalid request body"), nil
	}
	request, err := a.Service.GetRegistrationRequest(ctx, pathParam(invocation, "request_id"))
	if err != nil {
		return a.fail(err), nil
	}
	if err := a.requireRegistrationReview(ctx, access.SubjectID, &request, ""); err != nil {
		return a.fail(err), nil
	}
	if err := a.Service.RejectRegistration(ctx, request.ID, access.SubjectID, body.Reason); err != nil {
		return a.fail(err), nil
	}
	updated, err := a.Service.GetRegistrationRequest(ctx, request.ID)
	if err != nil {
		return a.fail(err), nil
	}
	return response.OK(registrationResponse(updated)), nil
}

func (a *API) requireRegistrationReview(ctx context.Context, userID string, request *identitydomain.RegistrationRequest, requestedTenantID string) error {
	if request == nil || request.RequestedTenantID == "" {
		return a.Authz.CheckPlatformAdmin(ctx, userID)
	}
	tenants := []string{request.RequestedTenantID}
	if requestedTenantID != "" && requestedTenantID != request.RequestedTenantID {
		tenants = append(tenants, requestedTenantID)
	}
	for _, tenantID := range tenants {
		if err := a.Authz.CheckTenantPermission(ctx, userID, tenantID, "iam.registration.review"); err != nil {
			return err
		}
	}
	return nil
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
	case errors.Is(err, identitydomain.ErrNotFound):
		return response.Fail(http.StatusNotFound, 40400, "资源不存在")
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

func userResponse(user identitydomain.User) map[string]any {
	profileClaims, err := json.Marshal(user.ProfileClaims())
	if err != nil {
		profileClaims = []byte(`{}`)
	}
	return map[string]any{
		"id": user.ID(), "email": user.Email(), "email_verified": user.EmailVerifiedAt() != nil,
		"email_verified_at": user.EmailVerifiedAt(), "display_name": user.DisplayName(),
		"profile_claims": json.RawMessage(profileClaims),
		"locale":         nullable(user.Locale()), "timezone": nullable(user.Timezone()), "status": user.Status(),
		"last_login_at": user.LastLoginAt(), "created_at": user.CreatedAt(), "updated_at": user.UpdatedAt(),
		"disabled_at": user.DisabledAt(), "deleted_at": user.DeletedAt(),
	}
}

func registrationResponse(request identitydomain.RegistrationRequest) map[string]any {
	return map[string]any{
		"id": request.ID, "email": request.Email, "display_name": request.DisplayName,
		"requested_tenant_id": nullable(request.RequestedTenantID), "source_app_id": nullable(request.SourceAppID),
		"status": request.Status, "email_verified_at": request.EmailVerifiedAt,
		"reviewed_by_user_id": nullable(request.ReviewedByUserID), "reviewed_at": request.ReviewedAt,
		"reject_reason": nullable(request.RejectReason), "created_user_id": nullable(request.CreatedUserID),
		"expires_at": request.ExpiresAt, "created_at": request.CreatedAt, "updated_at": request.UpdatedAt,
	}
}

func nullable(value string) any {
	if value == "" {
		return nil
	}
	return value
}
