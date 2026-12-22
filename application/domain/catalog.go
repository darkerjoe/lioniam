// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: 资源类型、权限目录与接入申请目录草案（M3）
// +----------------------------------------------------------------------
package domain

import (
	"context"
	"time"
)

type ResourceType struct {
	ID          string
	AppID       string
	Key         string
	Description string
	CreatedAt   time.Time
}

type Permission struct {
	ID            string
	AppID         string
	PermissionKey string
	ResourceType  string
	Action        string
	Description   string
	CreatedAt     time.Time
}

// CatalogDraft 是 application_requests.permission_catalog 的 JSON 结构。
type CatalogDraft struct {
	ResourceTypes []CatalogResourceType `json:"resource_types"`
	Permissions   []CatalogPermission   `json:"permissions"`
}

type CatalogResourceType struct {
	Key         string `json:"key"`
	Description string `json:"description,omitempty"`
}

type CatalogPermission struct {
	Resource    string `json:"resource"`
	Action      string `json:"action"`
	Description string `json:"description,omitempty"`
}

type CatalogRepository interface {
	CreateResourceType(ctx context.Context, resourceType ResourceType) error
	FindResourceType(ctx context.Context, appID, key string) (ResourceType, error)
	ListResourceTypes(ctx context.Context, appID string) ([]ResourceType, error)
	CreatePermission(ctx context.Context, permission Permission) error
	FindPermission(ctx context.Context, permissionKey string) (Permission, error)
	FindPermissionsByIDs(ctx context.Context, ids []string) ([]Permission, error)
	ListPermissions(ctx context.Context, appID string) ([]Permission, error)
}
