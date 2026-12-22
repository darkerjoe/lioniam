// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Principal、授权判定与资源 ACL 领域模型（M4）
// +----------------------------------------------------------------------
package domain

import (
	"context"
	"errors"
	"time"
)

var (
	ErrUserInactive         = errors.New("authz: user is inactive")
	ErrTenantUnavailable    = errors.New("authz: tenant is unavailable")
	ErrTenantForbidden      = errors.New("authz: tenant context is forbidden")
	ErrPermissionNotFound   = errors.New("authz: permission not found")
	ErrResourceTypeMismatch = errors.New("authz: resource type mismatch")
	ErrGrantNotFound        = errors.New("authz: resource grant not found")
	ErrGrantConflict        = errors.New("authz: resource grant already exists")
)

type Principal struct {
	UserID        string
	SubjectID     string
	SubjectType   string
	DisplayName   string
	Email         string
	EmailVerified bool
	TenantIDs     []string
	HomeTenantID  string
	PlatformAdmin bool
	Attributes    map[string]any
}

type Decision struct {
	Allow         bool
	Reason        string
	PolicyVersion string
	Scope         DecisionScope
	Fields        map[string][]string
}

type DecisionScope struct {
	TenantID    string
	OwnerIDs    []string
	ResourceIDs []string
	RowFilter   any
}

type ResourceGrant struct {
	ID              string
	TenantID        string
	ResourceType    string
	ResourceID      string
	SubjectType     string
	SubjectID       string
	PermissionKey   string
	GrantedByUserID string
	ExpiresAt       *time.Time
	CreatedAt       time.Time
}

type GrantFilter struct {
	TenantID     string
	AppID        string
	ResourceType string
	ResourceID   string
	Limit        int
	Offset       int
}

type AccessRepository interface {
	ListActiveTenants(ctx context.Context, userID string) (tenantIDs []string, homeTenantID string, err error)
	ListAdminAccess(ctx context.Context, userID string, platformAdmin bool) ([]TenantAccess, error)
	TenantActive(ctx context.Context, tenantID string) (bool, error)
	HasRolePermission(ctx context.Context, tenantID, userID, permissionKey string) (bool, error)
	HasResourceGrant(ctx context.Context, tenantID, resourceType, resourceID, userID, permissionKey string, now time.Time) (bool, error)
	GetRevision(ctx context.Context, tenantID string) (string, error)
	IncrementRevision(ctx context.Context, tenantID string, now time.Time) error
	IncrementAllRevisions(ctx context.Context, now time.Time) error
	CreateGrant(ctx context.Context, grant ResourceGrant) error
	FindGrantByID(ctx context.Context, grantID string) (ResourceGrant, error)
	DeleteGrant(ctx context.Context, grantID string) error
	ListGrants(ctx context.Context, filter GrantFilter) ([]ResourceGrant, error)
	CountGrants(ctx context.Context, filter GrantFilter) (int64, error)
}
