// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: 资源类型与权限目录用例（M3）
// +----------------------------------------------------------------------
package service

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"

	"github.com/darkerjoe/lioniam/application/domain"
	auditdomain "github.com/darkerjoe/lioniam/audit/domain"
	platformdomain "github.com/darkerjoe/lioniam/platform/domain"
	"github.com/darkerjoe/lioniam/platform/ids"
)

var catalogKeyPattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

type RegisterResourceTypeInput struct {
	AppID       string
	Key         string
	Description string
	ActorUserID string
}

type RegisterPermissionInput struct {
	AppID       string
	ResourceKey string
	Action      string
	Description string
	ActorUserID string
}

func (s *Service) RegisterResourceType(ctx context.Context, input RegisterResourceTypeInput) (domain.ResourceType, error) {
	if !catalogKeyPattern.MatchString(input.Key) {
		return domain.ResourceType{}, fmt.Errorf("%w: resource type key must match %s", domain.ErrInvalidCatalog, catalogKeyPattern)
	}
	var result domain.ResourceType
	if err := s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
		app, err := s.FindByID(txCtx, input.AppID)
		if err != nil {
			return err
		}
		if app.IsSystem() {
			return domain.ErrForbidden
		}
		if _, err := s.opts.Catalog.FindResourceType(txCtx, app.AppID(), input.Key); err == nil {
			return platformdomain.Conflict("resource_type", "key", "application.resource_type_exists", fmt.Sprintf("resource type %s.%s already exists", app.Slug(), input.Key), domain.ErrAlreadyExists)
		} else if !errors.Is(err, domain.ErrNotFound) {
			return err
		}
		id, err := ids.New()
		if err != nil {
			return err
		}
		resourceType := domain.ResourceType{
			ID: id, AppID: app.AppID(), Key: input.Key, Description: input.Description, CreatedAt: s.now(),
		}
		if err := s.opts.Catalog.CreateResourceType(txCtx, resourceType); err != nil {
			return err
		}
		metadata, err := json.Marshal(map[string]any{"app_id": app.AppID(), "key": input.Key})
		if err != nil {
			return err
		}
		if err := s.recordAudit(txCtx, auditdomain.AuditEvent{
			AppID: app.AppID(), ActorType: actorType(input.ActorUserID), ActorID: input.ActorUserID,
			Action: "application.resource_type.registered", TargetType: "resource_type", TargetID: resourceType.ID,
			Result: "success", Metadata: metadata,
		}); err != nil {
			return err
		}
		result = resourceType
		return nil
	}); err != nil {
		return domain.ResourceType{}, err
	}
	return result, nil
}

func (s *Service) RegisterPermission(ctx context.Context, input RegisterPermissionInput) (domain.Permission, error) {
	if !catalogKeyPattern.MatchString(input.ResourceKey) {
		return domain.Permission{}, fmt.Errorf("%w: resource key must match %s", domain.ErrInvalidCatalog, catalogKeyPattern)
	}
	if !catalogKeyPattern.MatchString(input.Action) {
		return domain.Permission{}, fmt.Errorf("%w: action must match %s", domain.ErrInvalidCatalog, catalogKeyPattern)
	}
	var result domain.Permission
	if err := s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
		app, err := s.FindByID(txCtx, input.AppID)
		if err != nil {
			return err
		}
		if app.IsSystem() {
			return domain.ErrForbidden
		}
		resourceType, err := s.opts.Catalog.FindResourceType(txCtx, app.AppID(), input.ResourceKey)
		if err != nil {
			if errors.Is(err, domain.ErrNotFound) {
				return fmt.Errorf("%w: resource type %s.%s is not registered", domain.ErrInvalidCatalog, app.Slug(), input.ResourceKey)
			}
			return err
		}
		resourceTypeKey := app.Slug() + "." + resourceType.Key
		permissionKey := resourceTypeKey + "." + input.Action
		if _, err := s.opts.Catalog.FindPermission(txCtx, permissionKey); err == nil {
			return platformdomain.Conflict("permission", "permission_key", "application.permission_exists", fmt.Sprintf("permission %s already exists", permissionKey), domain.ErrAlreadyExists)
		} else if !errors.Is(err, domain.ErrNotFound) {
			return err
		}
		id, err := ids.New()
		if err != nil {
			return err
		}
		permission := domain.Permission{
			ID: id, AppID: app.AppID(), PermissionKey: permissionKey, ResourceType: resourceTypeKey,
			Action: input.Action, Description: input.Description, CreatedAt: s.now(),
		}
		if err := s.opts.Catalog.CreatePermission(txCtx, permission); err != nil {
			return err
		}
		metadata, err := json.Marshal(map[string]any{
			"app_id": app.AppID(), "permission_key": permissionKey, "resource_type": resourceTypeKey, "action": input.Action,
		})
		if err != nil {
			return err
		}
		if err := s.recordAudit(txCtx, auditdomain.AuditEvent{
			AppID: app.AppID(), ActorType: actorType(input.ActorUserID), ActorID: input.ActorUserID,
			Action: "application.permission.registered", TargetType: "permission", TargetID: permission.ID,
			Result: "success", Metadata: metadata,
		}); err != nil {
			return err
		}
		result = permission
		return nil
	}); err != nil {
		return domain.Permission{}, err
	}
	return result, nil
}

func normalizePermissionCatalog(raw []byte) ([]byte, domain.CatalogDraft, error) {
	draft := domain.CatalogDraft{}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, draft, nil
	}
	if err := json.Unmarshal(raw, &draft); err != nil {
		return nil, domain.CatalogDraft{}, fmt.Errorf("%w: %v", domain.ErrInvalidCatalog, err)
	}
	resourceKeys := make(map[string]struct{}, len(draft.ResourceTypes))
	for _, item := range draft.ResourceTypes {
		if !catalogKeyPattern.MatchString(item.Key) {
			return nil, domain.CatalogDraft{}, fmt.Errorf("%w: resource type key %q is invalid", domain.ErrInvalidCatalog, item.Key)
		}
		if _, exists := resourceKeys[item.Key]; exists {
			return nil, domain.CatalogDraft{}, fmt.Errorf("%w: duplicate resource type %q", domain.ErrInvalidCatalog, item.Key)
		}
		resourceKeys[item.Key] = struct{}{}
	}
	permissionKeys := make(map[string]struct{}, len(draft.Permissions))
	for _, item := range draft.Permissions {
		if !catalogKeyPattern.MatchString(item.Resource) || !catalogKeyPattern.MatchString(item.Action) {
			return nil, domain.CatalogDraft{}, fmt.Errorf("%w: permission %q/%q is invalid", domain.ErrInvalidCatalog, item.Resource, item.Action)
		}
		if _, exists := resourceKeys[item.Resource]; !exists {
			return nil, domain.CatalogDraft{}, fmt.Errorf("%w: permission references unregistered resource type %q", domain.ErrInvalidCatalog, item.Resource)
		}
		key := item.Resource + "." + item.Action
		if _, exists := permissionKeys[key]; exists {
			return nil, domain.CatalogDraft{}, fmt.Errorf("%w: duplicate permission %q", domain.ErrInvalidCatalog, key)
		}
		permissionKeys[key] = struct{}{}
	}
	if len(draft.ResourceTypes) == 0 && len(draft.Permissions) == 0 {
		return nil, draft, nil
	}
	if draft.ResourceTypes == nil {
		draft.ResourceTypes = []domain.CatalogResourceType{}
	}
	if draft.Permissions == nil {
		draft.Permissions = []domain.CatalogPermission{}
	}
	normalized, err := json.Marshal(draft)
	if err != nil {
		return nil, domain.CatalogDraft{}, err
	}
	return normalized, draft, nil
}
