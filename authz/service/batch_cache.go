// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM authz/service/batch_cache
// +----------------------------------------------------------------------
package service

import (
	"context"
	"sync"
	"time"

	applicationdomain "github.com/darkerjoe/lioniam/application/domain"
	"github.com/darkerjoe/lioniam/authz/domain"
	identitydomain "github.com/darkerjoe/lioniam/identity/domain"
)

type batchCache[T any] struct {
	mu      sync.Mutex
	entries map[string]*batchCacheEntry[T]
}

type batchCacheEntry[T any] struct {
	once  sync.Once
	value T
	err   error
}

func newBatchCache[T any]() *batchCache[T] {
	return &batchCache[T]{entries: map[string]*batchCacheEntry[T]{}}
}

func (c *batchCache[T]) get(key string, load func() (T, error)) (T, error) {
	c.mu.Lock()
	entry, ok := c.entries[key]
	if !ok {
		entry = &batchCacheEntry[T]{}
		c.entries[key] = entry
	}
	c.mu.Unlock()
	entry.once.Do(func() {
		entry.value, entry.err = load()
	})
	return entry.value, entry.err
}

type batchTenantList struct {
	ids  []string
	home string
}

type batchUserReader struct {
	base  UserReader
	cache *batchCache[identitydomain.User]
}

func (r *batchUserReader) FindByID(ctx context.Context, id string) (identitydomain.User, error) {
	return r.cache.get("user\x00"+id, func() (identitydomain.User, error) {
		return r.base.FindByID(ctx, id)
	})
}

type batchPlatformAdminChecker struct {
	PlatformAdminChecker
	cache *batchCache[bool]
}

func (c *batchPlatformAdminChecker) IsPlatformAdmin(ctx context.Context, userID string) (bool, error) {
	return c.cache.get("platform\x00"+userID, func() (bool, error) {
		return c.PlatformAdminChecker.IsPlatformAdmin(ctx, userID)
	})
}

type batchCatalogReader struct {
	CatalogReader
	cache *batchCache[applicationdomain.Permission]
}

func (c *batchCatalogReader) FindPermission(ctx context.Context, permissionKey string) (applicationdomain.Permission, error) {
	return c.cache.get("permission\x00"+permissionKey, func() (applicationdomain.Permission, error) {
		return c.CatalogReader.FindPermission(ctx, permissionKey)
	})
}

type batchAccessRepository struct {
	domain.AccessRepository
	tenants        *batchCache[batchTenantList]
	tenantActive   *batchCache[bool]
	revisions      *batchCache[string]
	rolePermission *batchCache[bool]
	resourceGrant  *batchCache[bool]
}

func (r *batchAccessRepository) ListActiveTenants(ctx context.Context, userID string) ([]string, string, error) {
	value, err := r.tenants.get("tenants\x00"+userID, func() (batchTenantList, error) {
		ids, home, err := r.AccessRepository.ListActiveTenants(ctx, userID)
		return batchTenantList{ids: ids, home: home}, err
	})
	return value.ids, value.home, err
}

func (r *batchAccessRepository) TenantActive(ctx context.Context, tenantID string) (bool, error) {
	return r.tenantActive.get("tenant-active\x00"+tenantID, func() (bool, error) {
		return r.AccessRepository.TenantActive(ctx, tenantID)
	})
}

func (r *batchAccessRepository) GetRevision(ctx context.Context, tenantID string) (string, error) {
	return r.revisions.get("revision\x00"+tenantID, func() (string, error) {
		return r.AccessRepository.GetRevision(ctx, tenantID)
	})
}

func (r *batchAccessRepository) HasRolePermission(ctx context.Context, tenantID, userID, permissionKey string) (bool, error) {
	return r.rolePermission.get("role\x00"+tenantID+"\x00"+userID+"\x00"+permissionKey, func() (bool, error) {
		return r.AccessRepository.HasRolePermission(ctx, tenantID, userID, permissionKey)
	})
}

func (r *batchAccessRepository) HasResourceGrant(ctx context.Context, tenantID, resourceType, resourceID, userID, permissionKey string, now time.Time) (bool, error) {
	return r.resourceGrant.get("grant\x00"+tenantID+"\x00"+resourceType+"\x00"+resourceID+"\x00"+userID+"\x00"+permissionKey, func() (bool, error) {
		return r.AccessRepository.HasResourceGrant(ctx, tenantID, resourceType, resourceID, userID, permissionKey, now)
	})
}
