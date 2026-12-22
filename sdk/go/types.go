// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM Go SDK 公共类型（M4）
// +----------------------------------------------------------------------
package lioniam

import "time"

// Principal 是 /v1/principals/resolve 返回的主体。
type Principal struct {
	UserID        string         `json:"user_id"`
	SubjectID     string         `json:"subject_id"`
	SubjectType   string         `json:"subject_type"`
	DisplayName   string         `json:"display_name"`
	Email         string         `json:"email"`
	EmailVerified bool           `json:"email_verified"`
	TenantIDs     []string       `json:"tenant_ids"`
	HomeTenantID  string         `json:"home_tenant_id"`
	PlatformAdmin bool           `json:"platform_admin"`
	Attributes    map[string]any `json:"attributes"`
}

// Resource 是授权请求中的资源。
type Resource struct {
	Type       string         `json:"type"`
	ID         string         `json:"id"`
	Attributes map[string]any `json:"attributes,omitempty"`
}

// AuthorizeRequest 是 /v1/authz/authorize 请求体。
type AuthorizeRequest struct {
	TenantID string         `json:"tenant_id"`
	Resource Resource       `json:"resource"`
	Action   string         `json:"action"`
	Context  map[string]any `json:"context,omitempty"`
}

// Scope 是决策的行级范围。
type Scope struct {
	TenantID    string         `json:"tenant_id"`
	OwnerIDs    []string       `json:"owner_ids"`
	ResourceIDs []string       `json:"resource_ids"`
	RowFilter   map[string]any `json:"row_filter,omitempty"`
}

// AuthorizeDecision 是 /v1/authz/authorize 返回的决策。
type AuthorizeDecision struct {
	Allow         bool                `json:"allow"`
	Reason        string              `json:"reason"`
	PolicyVersion string              `json:"policy_version"`
	Scope         Scope               `json:"scope"`
	Fields        map[string][]string `json:"fields,omitempty"`
}

// CreateGrantRequest 是服务令牌创建资源 ACL 的请求体。
type CreateGrantRequest struct {
	TenantID      string     `json:"tenant_id"`
	ResourceType  string     `json:"resource_type"`
	ResourceID    string     `json:"resource_id"`
	SubjectType   string     `json:"subject_type,omitempty"`
	SubjectID     string     `json:"subject_id"`
	PermissionKey string     `json:"permission_key"`
	ExpiresAt     *time.Time `json:"expires_at,omitempty"`
	ActingUserID  string     `json:"acting_user_id,omitempty"`
}

// GrantFilter 是资源 ACL 列表过滤条件。
type GrantFilter struct {
	TenantID     string
	ResourceType string
	ResourceID   string
}

// Grant 是资源 ACL。
type Grant struct {
	ID              string     `json:"id"`
	TenantID        string     `json:"tenant_id"`
	ResourceType    string     `json:"resource_type"`
	ResourceID      string     `json:"resource_id"`
	SubjectType     string     `json:"subject_type"`
	SubjectID       string     `json:"subject_id"`
	PermissionKey   string     `json:"permission_key"`
	GrantedByUserID *string    `json:"granted_by_user_id"`
	ExpiresAt       *time.Time `json:"expires_at"`
	CreatedAt       time.Time  `json:"created_at"`
}
