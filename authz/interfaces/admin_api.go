// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Admin API：管理员上下文、角色、绑定与 ACL（M4）
// +----------------------------------------------------------------------
package interfaces

import (
	"context"
	"net/http"
	"strconv"
	"strings"

	"github.com/darkerjoe/liongo/core"
	ddquery "github.com/darkerjoe/liongo/ddd/application/query"
	applicationdomain "github.com/darkerjoe/lioniam/application/domain"
	authzdomain "github.com/darkerjoe/lioniam/authz/domain"
	authzservice "github.com/darkerjoe/lioniam/authz/service"
	oauthservice "github.com/darkerjoe/lioniam/oauth/service"
	"github.com/darkerjoe/lioniam/platform/response"
)

type roleCreateBody struct {
	Code          string   `json:"code"`
	Name          string   `json:"name"`
	Description   string   `json:"description"`
	PermissionIDs []string `json:"permission_ids"`
}

type roleUpdateBody struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

type rolePermissionsBody struct {
	PermissionIDs []string `json:"permission_ids"`
}

type bindingCreateBody struct {
	SubjectType string `json:"subject_type"`
	SubjectID   string `json:"subject_id"`
	RoleID      string `json:"role_id"`
}

func (a *API) AdminMe(ctx context.Context, invocation core.Invocation) (core.Reply, error) {
	if a.Service == nil || a.Tokens == nil {
		return response.Fail(http.StatusServiceUnavailable, 50300, "authz service unavailable"), nil
	}
	r, err := rawRequest(invocation)
	if err != nil {
		return response.Fail(http.StatusBadRequest, 40000, err.Error()), nil
	}
	access, err := a.authenticateAdmin(ctx, r)
	if err != nil {
		return a.fail(err), nil
	}
	adminContext, err := a.Service.AdminContext(ctx, access.SubjectID)
	if err != nil {
		return a.fail(err), nil
	}
	return response.OK(adminContextResponse(adminContext)), nil
}

func (a *API) AdminRolesCollection(ctx context.Context, invocation core.Invocation) (core.Reply, error) {
	if a.Service == nil || a.Tokens == nil {
		return response.Fail(http.StatusServiceUnavailable, 50300, "authz service unavailable"), nil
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
		page, size, err := parsePagination(r)
		if err != nil {
			return response.Fail(http.StatusBadRequest, 40000, err.Error()), nil
		}
		if a.Queries != nil {
			if err := a.Service.CheckTenantPermission(ctx, access.SubjectID, tenantID, "iam.role.manage"); err != nil {
				return a.fail(err), nil
			}
			result, queryErr := ddquery.DispatchTyped[authzservice.ListRolesQuery, authzservice.ListRolesResult](ctx, a.Queries, authzservice.ListRolesQuery{
				TenantID: tenantID, Limit: size, Offset: (page - 1) * size,
			})
			if queryErr != nil {
				return a.fail(queryErr), nil
			}
			return pageReply(result.Items, page, size, result.Total), nil
		}
		roles, total, err := a.Service.ListRoles(ctx, access.SubjectID, tenantID, size, (page-1)*size)
		if err != nil {
			return a.fail(err), nil
		}
		items := make([]map[string]any, 0, len(roles))
		for _, role := range roles {
			items = append(items, roleResponse(role))
		}
		return pageReply(items, page, size, total), nil
	case http.MethodPost:
		var body roleCreateBody
		if err := decodeRequiredJSON(r, &body); err != nil {
			return response.Fail(http.StatusBadRequest, 40000, "invalid request body"), nil
		}
		role, err := a.Service.CreateRole(ctx, authzservice.RoleCreateInput{
			ActorUserID: access.SubjectID, TenantID: tenantID, Code: body.Code, Name: body.Name,
			Description: body.Description, PermissionIDs: body.PermissionIDs,
		})
		if err != nil {
			return a.fail(err), nil
		}
		return response.OK(roleResponse(role)), nil
	default:
		return response.Fail(http.StatusMethodNotAllowed, 40500, "method not allowed"), nil
	}
}

func (a *API) AdminRoleItem(ctx context.Context, invocation core.Invocation) (core.Reply, error) {
	if a.Service == nil || a.Tokens == nil {
		return response.Fail(http.StatusServiceUnavailable, 50300, "authz service unavailable"), nil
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
	roleID := pathParam(invocation, "role_id")
	switch r.Method {
	case http.MethodGet:
		role, err := a.Service.GetRole(ctx, access.SubjectID, tenantID, roleID)
		if err != nil {
			return a.fail(err), nil
		}
		return response.OK(roleResponse(role)), nil
	case http.MethodPatch:
		var body roleUpdateBody
		if err := decodeRequiredJSON(r, &body); err != nil {
			return response.Fail(http.StatusBadRequest, 40000, "invalid request body"), nil
		}
		role, err := a.Service.UpdateRole(ctx, authzservice.RoleUpdateInput{
			ActorUserID: access.SubjectID, TenantID: tenantID, RoleID: roleID,
			Name: body.Name, Description: body.Description,
		})
		if err != nil {
			return a.fail(err), nil
		}
		return response.OK(roleResponse(role)), nil
	case http.MethodDelete:
		if err := a.Service.DeleteRole(ctx, access.SubjectID, tenantID, roleID); err != nil {
			return a.fail(err), nil
		}
		return response.OK(map[string]any{}), nil
	default:
		return response.Fail(http.StatusMethodNotAllowed, 40500, "method not allowed"), nil
	}
}

func (a *API) AdminPermissionsCollection(ctx context.Context, invocation core.Invocation) (core.Reply, error) {
	if a.Service == nil || a.Tokens == nil {
		return response.Fail(http.StatusServiceUnavailable, 50300, "authz service unavailable"), nil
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
	permissions, err := a.Service.ListPermissionCatalog(ctx, access.SubjectID,
		r.URL.Query().Get("tenant_id"), r.URL.Query().Get("app_id"))
	if err != nil {
		return a.fail(err), nil
	}
	items := make([]map[string]any, 0, len(permissions))
	for _, permission := range permissions {
		items = append(items, permissionResponse(permission))
	}
	return response.OK(items), nil
}

func (a *API) AdminPlatformAdminsCollection(ctx context.Context, invocation core.Invocation) (core.Reply, error) {
	if a.Service == nil || a.Tokens == nil {
		return response.Fail(http.StatusServiceUnavailable, 50300, "authz service unavailable"), nil
	}
	r, err := rawRequest(invocation)
	if err != nil {
		return response.Fail(http.StatusBadRequest, 40000, err.Error()), nil
	}
	access, err := a.authenticateAdmin(ctx, r)
	if err != nil {
		return a.fail(err), nil
	}
	switch r.Method {
	case http.MethodGet:
		if a.Queries != nil {
			if err := a.Service.CheckPlatformAdmin(ctx, access.SubjectID); err != nil {
				return a.fail(err), nil
			}
			result, queryErr := ddquery.DispatchTyped[authzservice.ListPlatformAdminsQuery, authzservice.ListPlatformAdminsResult](ctx, a.Queries, authzservice.ListPlatformAdminsQuery{Limit: 1000})
			if queryErr != nil {
				return a.fail(queryErr), nil
			}
			return response.OK(result.Items), nil
		}
		admins, _, err := a.Service.ListPlatformAdmins(ctx, access.SubjectID, 1000, 0)
		if err != nil {
			return a.fail(err), nil
		}
		items := make([]map[string]any, 0, len(admins))
		for _, admin := range admins {
			items = append(items, platformAdminResponse(admin))
		}
		return response.OK(items), nil
	case http.MethodPost:
		var body struct {
			UserID string `json:"user_id"`
		}
		if err := decodeRequiredJSON(r, &body); err != nil {
			return response.Fail(http.StatusBadRequest, 40000, "invalid request body"), nil
		}
		admin, err := a.Service.GrantPlatformAdmin(ctx, access.SubjectID, body.UserID)
		if err != nil {
			return a.fail(err), nil
		}
		return response.OK(platformAdminResponse(admin)), nil
	default:
		return response.Fail(http.StatusMethodNotAllowed, 40500, "method not allowed"), nil
	}
}

func (a *API) AdminPlatformAdminItem(ctx context.Context, invocation core.Invocation) (core.Reply, error) {
	if a.Service == nil || a.Tokens == nil {
		return response.Fail(http.StatusServiceUnavailable, 50300, "authz service unavailable"), nil
	}
	r, err := rawRequest(invocation)
	if err != nil {
		return response.Fail(http.StatusBadRequest, 40000, err.Error()), nil
	}
	if r.Method != http.MethodDelete {
		return response.Fail(http.StatusMethodNotAllowed, 40500, "method not allowed"), nil
	}
	access, err := a.authenticateAdmin(ctx, r)
	if err != nil {
		return a.fail(err), nil
	}
	if err := a.Service.RevokePlatformAdmin(ctx, access.SubjectID, pathParam(invocation, "user_id")); err != nil {
		return a.fail(err), nil
	}
	return response.OK(map[string]any{}), nil
}

func (a *API) AdminRolePermissions(ctx context.Context, invocation core.Invocation) (core.Reply, error) {
	if a.Service == nil || a.Tokens == nil {
		return response.Fail(http.StatusServiceUnavailable, 50300, "authz service unavailable"), nil
	}
	r, err := rawRequest(invocation)
	if err != nil {
		return response.Fail(http.StatusBadRequest, 40000, err.Error()), nil
	}
	if r.Method != http.MethodPut {
		return response.Fail(http.StatusMethodNotAllowed, 40500, "method not allowed"), nil
	}
	access, err := a.authenticateAdmin(ctx, r)
	if err != nil {
		return a.fail(err), nil
	}
	var body rolePermissionsBody
	if err := decodeRequiredJSON(r, &body); err != nil {
		return response.Fail(http.StatusBadRequest, 40000, "invalid request body"), nil
	}
	role, err := a.Service.SetRolePermissions(ctx, authzservice.RolePermissionsInput{
		ActorUserID: access.SubjectID, TenantID: pathParam(invocation, "tenant_id"),
		RoleID: pathParam(invocation, "role_id"), PermissionIDs: body.PermissionIDs,
	})
	if err != nil {
		return a.fail(err), nil
	}
	return response.OK(roleResponse(role)), nil
}

func (a *API) AdminBindingsCollection(ctx context.Context, invocation core.Invocation) (core.Reply, error) {
	if a.Service == nil || a.Tokens == nil {
		return response.Fail(http.StatusServiceUnavailable, 50300, "authz service unavailable"), nil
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
		page, size, err := parsePagination(r)
		if err != nil {
			return response.Fail(http.StatusBadRequest, 40000, err.Error()), nil
		}
		if a.Queries != nil {
			if err := a.Service.CheckTenantPermission(ctx, access.SubjectID, tenantID, "iam.role.manage"); err != nil {
				return a.fail(err), nil
			}
			result, queryErr := ddquery.DispatchTyped[authzservice.ListRoleBindingsQuery, authzservice.ListRoleBindingsResult](ctx, a.Queries, authzservice.ListRoleBindingsQuery{
				TenantID: tenantID, SubjectID: strings.TrimSpace(r.URL.Query().Get("subject_id")),
				RoleID: strings.TrimSpace(r.URL.Query().Get("role_id")), Limit: size, Offset: (page - 1) * size,
			})
			if queryErr != nil {
				return a.fail(queryErr), nil
			}
			return pageReply(result.Items, page, size, result.Total), nil
		}
		bindings, total, err := a.Service.ListBindings(ctx, access.SubjectID, tenantID,
			strings.TrimSpace(r.URL.Query().Get("subject_id")),
			strings.TrimSpace(r.URL.Query().Get("role_id")), size, (page-1)*size)
		if err != nil {
			return a.fail(err), nil
		}
		items := make([]map[string]any, 0, len(bindings))
		for _, binding := range bindings {
			items = append(items, bindingResponse(binding))
		}
		return pageReply(items, page, size, total), nil
	case http.MethodPost:
		var body bindingCreateBody
		if err := decodeRequiredJSON(r, &body); err != nil {
			return response.Fail(http.StatusBadRequest, 40000, "invalid request body"), nil
		}
		binding, err := a.Service.CreateBinding(ctx, authzservice.BindingCreateInput{
			ActorUserID: access.SubjectID, TenantID: tenantID, SubjectType: body.SubjectType,
			SubjectID: body.SubjectID, RoleID: body.RoleID,
		})
		if err != nil {
			return a.fail(err), nil
		}
		return response.OK(bindingResponse(binding)), nil
	default:
		return response.Fail(http.StatusMethodNotAllowed, 40500, "method not allowed"), nil
	}
}

func (a *API) AdminBindingItem(ctx context.Context, invocation core.Invocation) (core.Reply, error) {
	if a.Service == nil || a.Tokens == nil {
		return response.Fail(http.StatusServiceUnavailable, 50300, "authz service unavailable"), nil
	}
	r, err := rawRequest(invocation)
	if err != nil {
		return response.Fail(http.StatusBadRequest, 40000, err.Error()), nil
	}
	if r.Method != http.MethodDelete {
		return response.Fail(http.StatusMethodNotAllowed, 40500, "method not allowed"), nil
	}
	access, err := a.authenticateAdmin(ctx, r)
	if err != nil {
		return a.fail(err), nil
	}
	if err := a.Service.DeleteBinding(ctx, access.SubjectID, pathParam(invocation, "tenant_id"), pathParam(invocation, "binding_id")); err != nil {
		return a.fail(err), nil
	}
	return response.OK(map[string]any{}), nil
}

func (a *API) AdminGrantsCollection(ctx context.Context, invocation core.Invocation) (core.Reply, error) {
	if a.Service == nil || a.Tokens == nil {
		return response.Fail(http.StatusServiceUnavailable, 50300, "authz service unavailable"), nil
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
		page, size, err := parsePagination(r)
		if err != nil {
			return response.Fail(http.StatusBadRequest, 40000, err.Error()), nil
		}
		if a.Queries != nil {
			if err := a.Service.CheckTenantPermission(ctx, access.SubjectID, tenantID, "iam.grant.manage"); err != nil {
				return a.fail(err), nil
			}
			result, queryErr := ddquery.DispatchTyped[authzservice.ListAdminGrantsQuery, authzservice.ListAdminGrantsResult](ctx, a.Queries, authzservice.ListAdminGrantsQuery{
				TenantID: tenantID, Limit: size, Offset: (page - 1) * size,
			})
			if queryErr != nil {
				return a.fail(queryErr), nil
			}
			return pageReply(result.Items, page, size, result.Total), nil
		}
		grants, total, err := a.Service.ListAdminGrants(ctx, access.SubjectID, tenantID, size, (page-1)*size)
		if err != nil {
			return a.fail(err), nil
		}
		items := make([]map[string]any, 0, len(grants))
		for _, grant := range grants {
			items = append(items, grantResponse(grant))
		}
		return pageReply(items, page, size, total), nil
	case http.MethodPost:
		var body grantBody
		if err := decodeRequiredJSON(r, &body); err != nil {
			return response.Fail(http.StatusBadRequest, 40000, "invalid request body"), nil
		}
		grant, err := a.Service.CreateAdminGrant(ctx, access.SubjectID, authzservice.GrantInput{
			TenantID: tenantID, ResourceType: body.ResourceType, ResourceID: body.ResourceID,
			SubjectType: body.SubjectType, SubjectID: body.SubjectID, PermissionKey: body.PermissionKey,
			ExpiresAt: body.ExpiresAt, ActingUserID: body.ActingUserID,
		})
		if err != nil {
			return a.fail(err), nil
		}
		return response.OK(grantResponse(grant)), nil
	default:
		return response.Fail(http.StatusMethodNotAllowed, 40500, "method not allowed"), nil
	}
}

func (a *API) AdminGrantItem(ctx context.Context, invocation core.Invocation) (core.Reply, error) {
	if a.Service == nil || a.Tokens == nil {
		return response.Fail(http.StatusServiceUnavailable, 50300, "authz service unavailable"), nil
	}
	r, err := rawRequest(invocation)
	if err != nil {
		return response.Fail(http.StatusBadRequest, 40000, err.Error()), nil
	}
	if r.Method != http.MethodDelete {
		return response.Fail(http.StatusMethodNotAllowed, 40500, "method not allowed"), nil
	}
	access, err := a.authenticateAdmin(ctx, r)
	if err != nil {
		return a.fail(err), nil
	}
	if err := a.Service.DeleteAdminGrant(ctx, access.SubjectID, pathParam(invocation, "tenant_id"), pathParam(invocation, "grant_id")); err != nil {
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

func parsePagination(r *http.Request) (int, int, error) {
	page := 1
	size := 20
	if value := strings.TrimSpace(r.URL.Query().Get("page")); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed < 1 {
			return 0, 0, errInvalidPage
		}
		page = parsed
	}
	if value := strings.TrimSpace(r.URL.Query().Get("size")); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed < 1 || parsed > 100 {
			return 0, 0, errInvalidPage
		}
		size = parsed
	}
	return page, size, nil
}

var errInvalidPage = &paginationError{}

type paginationError struct{}

func (e *paginationError) Error() string { return "invalid page or size" }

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

func adminContextResponse(value authzservice.AdminContext) map[string]any {
	tenants := make([]map[string]any, 0, len(value.Tenants))
	for _, tenant := range value.Tenants {
		permissions := tenant.Permissions
		if permissions == nil {
			permissions = []string{}
		}
		tenants = append(tenants, map[string]any{
			"tenant_id": tenant.TenantID, "name": tenant.Name, "admin": tenant.Admin, "permissions": permissions,
		})
	}
	return map[string]any{
		"user_id": value.UserID, "display_name": value.DisplayName,
		"platform_admin": value.PlatformAdmin, "tenants": tenants,
	}
}

func roleResponse(role authzdomain.Role) map[string]any {
	permissionIDs := role.PermissionIDs
	if permissionIDs == nil {
		permissionIDs = []string{}
	}
	return map[string]any{
		"id": role.ID, "tenant_id": role.TenantID, "code": role.Code, "name": role.Name,
		"description": role.Description, "is_system": role.IsSystem, "permission_ids": permissionIDs,
		"created_at": role.CreatedAt, "updated_at": role.UpdatedAt,
	}
}

func permissionResponse(permission applicationdomain.Permission) map[string]any {
	return map[string]any{
		"id": permission.ID, "app_id": permission.AppID, "permission_key": permission.PermissionKey,
		"resource_type": permission.ResourceType, "action": permission.Action,
		"description": permission.Description, "created_at": permission.CreatedAt,
	}
}

func platformAdminResponse(admin authzdomain.PlatformAdmin) map[string]any {
	var grantedBy any
	if admin.GrantedByUserID != "" {
		grantedBy = admin.GrantedByUserID
	}
	return map[string]any{
		"user_id": admin.UserID, "granted_by_user_id": grantedBy, "created_at": admin.CreatedAt,
		"display_name": admin.DisplayName, "email": admin.Email,
	}
}

func bindingResponse(binding authzdomain.RoleBinding) map[string]any {
	var grantedBy any
	if binding.GrantedByUserID != "" {
		grantedBy = binding.GrantedByUserID
	}
	return map[string]any{
		"id": binding.ID, "tenant_id": binding.TenantID, "subject_type": binding.SubjectType,
		"subject_id": binding.SubjectID, "role_id": binding.RoleID,
		"granted_by_user_id": grantedBy, "created_at": binding.CreatedAt,
	}
}
