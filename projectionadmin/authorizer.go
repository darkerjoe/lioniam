// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM OAuth2/OIDC authorizer for Liongo projection worker
// +----------------------------------------------------------------------
package projectionadmin

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/darkerjoe/liongo/ddd/infrastructure/projection"
	"github.com/darkerjoe/lioniam/oauth/service"
)

const (
	DefaultRequiredScope      = "iam.admin"
	DefaultRequiredPermission = "iam.projection.manage"
	DefaultTenantHeader       = "X-LionIAM-Tenant-ID"
)

// TokenVerifier verifies a LionIAM access token.
type TokenVerifier interface {
	VerifyAccessToken(ctx context.Context, raw string) (service.AccessToken, error)
}

// PermissionChecker checks platform and tenant authorization.
type PermissionChecker interface {
	CheckPlatformAdmin(ctx context.Context, userID string) error
	CheckTenantPermission(ctx context.Context, userID, tenantID, permissionKey string) error
}

// Authorizer verifies LionIAM bearer tokens and projection management
// permissions for Liongo Worker maintenance requests.
type Authorizer struct {
	Tokens             TokenVerifier
	Authz              PermissionChecker
	RequiredScope      string
	RequiredPermission string
	TenantHeader       string
}

// NewAuthorizer creates an authorizer with the default projection permission
// and tenant header settings.
func NewAuthorizer(tokens TokenVerifier, authz PermissionChecker) *Authorizer {
	return &Authorizer{
		Tokens: tokens, Authz: authz,
		RequiredScope:      DefaultRequiredScope,
		RequiredPermission: DefaultRequiredPermission,
		TenantHeader:       DefaultTenantHeader,
	}
}

// AuthorizeAdmin validates the Bearer token and checks either platform admin
// (no tenant header) or the configured tenant permission (tenant header set).
func (a *Authorizer) AuthorizeAdmin(ctx context.Context, r *http.Request) (projection.AdminIdentity, error) {
	if a == nil || a.Tokens == nil || a.Authz == nil {
		return projection.AdminIdentity{}, projection.ErrAdminForbidden
	}
	header := ""
	if r != nil {
		header = r.Header.Get("Authorization")
	}
	if !strings.HasPrefix(strings.ToLower(header), "bearer ") {
		return projection.AdminIdentity{}, projection.ErrAdminUnauthorized
	}
	access, err := a.Tokens.VerifyAccessToken(ctx, strings.TrimSpace(header[len("Bearer "):]))
	if err != nil {
		return projection.AdminIdentity{}, fmt.Errorf("%w: invalid token", projection.ErrAdminUnauthorized)
	}
	scope := a.RequiredScope
	if scope == "" {
		scope = DefaultRequiredScope
	}
	permission := a.RequiredPermission
	if permission == "" {
		permission = DefaultRequiredPermission
	}
	if access.SubjectType != "user" || !hasScope(access.Scope, scope) {
		return projection.AdminIdentity{}, projection.ErrAdminForbidden
	}
	tenantID := ""
	if r != nil {
		tenantHeader := a.TenantHeader
		if tenantHeader == "" {
			tenantHeader = DefaultTenantHeader
		}
		tenantID = strings.TrimSpace(r.Header.Get(tenantHeader))
	}
	if tenantID != "" {
		if err := a.Authz.CheckTenantPermission(ctx, access.SubjectID, tenantID, permission); err != nil {
			return projection.AdminIdentity{}, fmt.Errorf("%w: tenant permission", projection.ErrAdminForbidden)
		}
	} else if err := a.Authz.CheckPlatformAdmin(ctx, access.SubjectID); err != nil {
		return projection.AdminIdentity{}, fmt.Errorf("%w: platform admin", projection.ErrAdminForbidden)
	}
	return projection.AdminIdentity{
		SubjectID: access.SubjectID, SubjectType: access.SubjectType,
		ClientID: access.ClientID, TenantID: tenantID,
		Scopes: strings.Fields(access.Scope),
	}, nil
}

func hasScope(raw, required string) bool {
	for _, value := range strings.Fields(raw) {
		if value == required {
			return true
		}
	}
	return false
}
