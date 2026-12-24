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
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"time"
)

var catalogKeyPattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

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

const maxCatalogDraftSize = 16384

// ParseCatalogDraft 解析并校验接入申请中的权限目录草案。
func ParseCatalogDraft(raw []byte) (CatalogDraft, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return CatalogDraft{ResourceTypes: []CatalogResourceType{}, Permissions: []CatalogPermission{}}, nil
	}
	if len(raw) > maxCatalogDraftSize {
		return CatalogDraft{}, fmt.Errorf("%w: permission catalog is too large", ErrInvalidCatalog)
	}
	var draft CatalogDraft
	if err := json.Unmarshal(raw, &draft); err != nil {
		return CatalogDraft{}, fmt.Errorf("%w: %v", ErrInvalidCatalog, err)
	}
	if draft.ResourceTypes == nil {
		draft.ResourceTypes = []CatalogResourceType{}
	}
	if draft.Permissions == nil {
		draft.Permissions = []CatalogPermission{}
	}
	if err := draft.Validate(); err != nil {
		return CatalogDraft{}, err
	}
	return draft, nil
}

func (d CatalogDraft) Validate() error {
	resourceKeys := make(map[string]struct{}, len(d.ResourceTypes))
	for _, item := range d.ResourceTypes {
		if !catalogKeyPattern.MatchString(item.Key) {
			return fmt.Errorf("%w: resource type key %q is invalid", ErrInvalidCatalog, item.Key)
		}
		if _, exists := resourceKeys[item.Key]; exists {
			return fmt.Errorf("%w: duplicate resource type %q", ErrInvalidCatalog, item.Key)
		}
		resourceKeys[item.Key] = struct{}{}
	}
	permissionKeys := make(map[string]struct{}, len(d.Permissions))
	for _, item := range d.Permissions {
		if !catalogKeyPattern.MatchString(item.Resource) || !catalogKeyPattern.MatchString(item.Action) {
			return fmt.Errorf("%w: permission %q/%q is invalid", ErrInvalidCatalog, item.Resource, item.Action)
		}
		if _, exists := resourceKeys[item.Resource]; !exists {
			return fmt.Errorf("%w: permission references unregistered resource type %q", ErrInvalidCatalog, item.Resource)
		}
		key := item.Resource + "." + item.Action
		if _, exists := permissionKeys[key]; exists {
			return fmt.Errorf("%w: duplicate permission %q", ErrInvalidCatalog, key)
		}
		permissionKeys[key] = struct{}{}
	}
	return nil
}

func (d CatalogDraft) Copy() CatalogDraft {
	return CatalogDraft{
		ResourceTypes: append([]CatalogResourceType{}, d.ResourceTypes...),
		Permissions:   append([]CatalogPermission{}, d.Permissions...),
	}
}

// MarshalJSON 对空目录输出 {}，否则固定输出两个数组字段，避免 nil 变成 null。
func (d CatalogDraft) MarshalJSON() ([]byte, error) {
	if len(d.ResourceTypes) == 0 && len(d.Permissions) == 0 {
		return []byte(`{}`), nil
	}
	resourceTypes := d.ResourceTypes
	if resourceTypes == nil {
		resourceTypes = []CatalogResourceType{}
	}
	permissions := d.Permissions
	if permissions == nil {
		permissions = []CatalogPermission{}
	}
	return json.Marshal(struct {
		ResourceTypes []CatalogResourceType `json:"resource_types"`
		Permissions   []CatalogPermission   `json:"permissions"`
	}{ResourceTypes: resourceTypes, Permissions: permissions})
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
