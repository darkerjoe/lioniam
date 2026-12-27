// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Authz read-side DAO adapter coverage tests
// +----------------------------------------------------------------------
package infra

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/darkerjoe/liongo/ddd/application/dto"
	"github.com/darkerjoe/liongo/ddd/infrastructure/dao"
	authzdomain "github.com/darkerjoe/lioniam/authz/domain"
)

type roleCoverageReader struct {
	role     authzdomain.Role
	findErr  error
	listErr  error
	tenantID string
	limit    int
	offset   int
	total    int64
}

func (r *roleCoverageReader) FindByID(_ context.Context, id string) (authzdomain.Role, error) {
	if r.findErr != nil {
		return authzdomain.Role{}, r.findErr
	}
	if id != r.role.ID {
		return authzdomain.Role{}, authzdomain.ErrNotFound
	}
	return r.role, nil
}

func (r *roleCoverageReader) ListRoles(_ context.Context, tenantID string, limit, offset int) ([]authzdomain.Role, int64, error) {
	r.tenantID, r.limit, r.offset = tenantID, limit, offset
	if r.listErr != nil {
		return nil, 0, r.listErr
	}
	return []authzdomain.Role{r.role}, r.total, nil
}

type bindingCoverageReader struct {
	binding  authzdomain.RoleBinding
	findErr  error
	listErr  error
	tenantID string
	subject  string
	roleID   string
	limit    int
	offset   int
	total    int64
}

func (r *bindingCoverageReader) FindBindingByID(_ context.Context, id string) (authzdomain.RoleBinding, error) {
	if r.findErr != nil {
		return authzdomain.RoleBinding{}, r.findErr
	}
	if id != r.binding.ID {
		return authzdomain.RoleBinding{}, authzdomain.ErrNotFound
	}
	return r.binding, nil
}

func (r *bindingCoverageReader) ListBindings(_ context.Context, tenantID, subjectID, roleID string, limit, offset int) ([]authzdomain.RoleBinding, int64, error) {
	r.tenantID, r.subject, r.roleID, r.limit, r.offset = tenantID, subjectID, roleID, limit, offset
	if r.listErr != nil {
		return nil, 0, r.listErr
	}
	return []authzdomain.RoleBinding{r.binding}, r.total, nil
}

type grantCoverageReader struct {
	grant       authzdomain.ResourceGrant
	findErr     error
	listErr     error
	countErr    error
	filter      authzdomain.GrantFilter
	countFilter authzdomain.GrantFilter
	total       int64
}

func (r *grantCoverageReader) FindGrantByID(_ context.Context, id string) (authzdomain.ResourceGrant, error) {
	if r.findErr != nil {
		return authzdomain.ResourceGrant{}, r.findErr
	}
	if id != r.grant.ID {
		return authzdomain.ResourceGrant{}, authzdomain.ErrGrantNotFound
	}
	return r.grant, nil
}

func (r *grantCoverageReader) ListGrants(_ context.Context, filter authzdomain.GrantFilter) ([]authzdomain.ResourceGrant, error) {
	r.filter = filter
	if r.listErr != nil {
		return nil, r.listErr
	}
	return []authzdomain.ResourceGrant{r.grant}, nil
}

func (r *grantCoverageReader) CountGrants(_ context.Context, filter authzdomain.GrantFilter) (int64, error) {
	r.countFilter = filter
	if r.countErr != nil {
		return 0, r.countErr
	}
	return r.total, nil
}

type platformAdminCoverageReader struct {
	admin   authzdomain.PlatformAdmin
	findErr error
	listErr error
	limit   int
	offset  int
	total   int64
}

func (r *platformAdminCoverageReader) FindByUserID(_ context.Context, userID string) (authzdomain.PlatformAdmin, error) {
	if r.findErr != nil {
		return authzdomain.PlatformAdmin{}, r.findErr
	}
	if userID != r.admin.UserID {
		return authzdomain.PlatformAdmin{}, authzdomain.ErrNotFound
	}
	return r.admin, nil
}

func (r *platformAdminCoverageReader) List(_ context.Context, limit, offset int) ([]authzdomain.PlatformAdmin, int64, error) {
	r.limit, r.offset = limit, offset
	if r.listErr != nil {
		return nil, 0, r.listErr
	}
	return []authzdomain.PlatformAdmin{r.admin}, r.total, nil
}

func TestRoleDAOAdapterCoverage(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	role := authzdomain.Role{
		ID: "role-1", TenantID: "tenant-1", Code: "admin", Name: "Admin",
		PermissionIDs: []string{"perm-1"}, CreatedAt: now, UpdatedAt: now,
	}
	reader := &roleCoverageReader{role: role, total: 4}
	adapter := NewRoleDAO(reader)
	got, err := adapter.Find(ctx, role.ID)
	if err != nil || got.ID != role.ID || got.Code != "admin" || len(got.PermissionIDs) != 1 {
		t.Fatalf("Find = %+v, %v", got, err)
	}
	if _, err := adapter.Find(ctx, "missing"); !errors.Is(err, dao.ErrNotFound) {
		t.Fatalf("missing role err = %v", err)
	}
	reader.findErr = errors.New("role find failed")
	if _, err := adapter.Find(ctx, role.ID); err == nil {
		t.Fatal("Find error must propagate")
	}
	reader.findErr = nil
	result, err := adapter.List(ctx, dao.Query{
		Filters: map[string]any{"tenant_id": "tenant-1"},
		Page:    dto.PageRequest{Page: 2, PageSize: 5},
	})
	if err != nil || result.Total != 4 || len(result.Items) != 1 || result.Page != 2 || reader.tenantID != "tenant-1" || reader.limit != 5 || reader.offset != 5 {
		t.Fatalf("List = %+v, %v reader=%+v", result, err, reader)
	}
	reader.listErr = errors.New("role list failed")
	if _, err := adapter.List(ctx, dao.Query{}); err == nil {
		t.Fatal("List error must propagate")
	}
	if _, err := (&RoleDAO{}).Find(ctx, role.ID); err == nil {
		t.Fatal("nil reader Find must fail")
	}
	if _, err := (&RoleDAO{}).List(ctx, dao.Query{}); err == nil {
		t.Fatal("nil reader List must fail")
	}
}

func TestRoleBindingDAOAdapterCoverage(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	binding := authzdomain.RoleBinding{
		ID: "binding-1", TenantID: "tenant-1", SubjectType: "user", SubjectID: "user-1",
		RoleID: "role-1", GrantedByUserID: "admin-1", CreatedAt: now,
	}
	reader := &bindingCoverageReader{binding: binding, total: 2}
	adapter := NewRoleBindingDAO(reader)
	got, err := adapter.Find(ctx, binding.ID)
	if err != nil || got.ID != binding.ID || got.SubjectID != "user-1" || got.GrantedByUserID == nil {
		t.Fatalf("Find = %+v, %v", got, err)
	}
	if _, err := adapter.Find(ctx, "missing"); !errors.Is(err, dao.ErrNotFound) {
		t.Fatalf("missing binding err = %v", err)
	}
	reader.findErr = errors.New("binding find failed")
	if _, err := adapter.Find(ctx, binding.ID); err == nil {
		t.Fatal("Find error must propagate")
	}
	reader.findErr = nil
	result, err := adapter.List(ctx, dao.Query{
		Filters: map[string]any{"tenant_id": "tenant-1", "subject_id": "user-1", "role_id": "role-1"},
		Page:    dto.PageRequest{Page: 1, PageSize: 10},
	})
	if err != nil || result.Total != 2 || len(result.Items) != 1 || reader.subject != "user-1" || reader.roleID != "role-1" || reader.limit != 10 {
		t.Fatalf("List = %+v, %v reader=%+v", result, err, reader)
	}
	reader.listErr = errors.New("binding list failed")
	if _, err := adapter.List(ctx, dao.Query{}); err == nil {
		t.Fatal("List error must propagate")
	}
	if _, err := (&RoleBindingDAO{}).Find(ctx, binding.ID); err == nil {
		t.Fatal("nil reader Find must fail")
	}
	if _, err := (&RoleBindingDAO{}).List(ctx, dao.Query{}); err == nil {
		t.Fatal("nil reader List must fail")
	}
}

func TestGrantDAOAdapterCoverage(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	grant := authzdomain.ResourceGrant{
		ID: "grant-1", TenantID: "tenant-1", ResourceType: "application", ResourceID: "app-1",
		SubjectType: "user", SubjectID: "user-1", PermissionKey: "application.read",
		GrantedByUserID: "admin-1", CreatedAt: now,
	}
	reader := &grantCoverageReader{grant: grant, total: 3}
	adapter := NewGrantDAO(reader)
	got, err := adapter.Find(ctx, grant.ID)
	if err != nil || got.ID != grant.ID || got.PermissionKey != "application.read" || got.GrantedByUserID == nil {
		t.Fatalf("Find = %+v, %v", got, err)
	}
	if _, err := adapter.Find(ctx, "missing"); !errors.Is(err, dao.ErrNotFound) {
		t.Fatalf("missing grant err = %v", err)
	}
	reader.findErr = authzdomain.ErrNotFound
	if _, err := adapter.Find(ctx, grant.ID); !errors.Is(err, dao.ErrNotFound) {
		t.Fatalf("generic not-found err = %v", err)
	}
	reader.findErr = errors.New("grant find failed")
	if _, err := adapter.Find(ctx, grant.ID); err == nil {
		t.Fatal("Find error must propagate")
	}
	reader.findErr = nil
	result, err := adapter.List(ctx, dao.Query{
		Filters: map[string]any{"tenant_id": "tenant-1"}, Page: dto.PageRequest{Page: 1, PageSize: 7},
	})
	if err != nil || result.Total != 3 || len(result.Items) != 1 || reader.filter.TenantID != "tenant-1" || reader.filter.Limit != 7 || reader.countFilter.TenantID != "tenant-1" {
		t.Fatalf("List = %+v, %v reader=%+v", result, err, reader)
	}
	reader.listErr = errors.New("grant list failed")
	if _, err := adapter.List(ctx, dao.Query{}); err == nil {
		t.Fatal("List error must propagate")
	}
	reader.listErr = nil
	reader.countErr = errors.New("grant count failed")
	if _, err := adapter.List(ctx, dao.Query{}); err == nil {
		t.Fatal("Count error must propagate")
	}
	if _, err := (&GrantDAO{}).Find(ctx, grant.ID); err == nil {
		t.Fatal("nil reader Find must fail")
	}
	if _, err := (&GrantDAO{}).List(ctx, dao.Query{}); err == nil {
		t.Fatal("nil reader List must fail")
	}
}

func TestPlatformAdminDAOAdapterCoverage(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	admin := authzdomain.PlatformAdmin{
		UserID: "admin-1", GrantedByUserID: "admin-0", CreatedAt: now,
		DisplayName: "Platform Admin", Email: "admin@example.com",
	}
	reader := &platformAdminCoverageReader{admin: admin, total: 6}
	adapter := NewPlatformAdminDAO(reader)
	got, err := adapter.Find(ctx, admin.UserID)
	if err != nil || got.UserID != admin.UserID || got.Email != admin.Email || got.GrantedByUserID == nil {
		t.Fatalf("Find = %+v, %v", got, err)
	}
	if _, err := adapter.Find(ctx, "missing"); !errors.Is(err, dao.ErrNotFound) {
		t.Fatalf("missing admin err = %v", err)
	}
	reader.findErr = errors.New("admin find failed")
	if _, err := adapter.Find(ctx, admin.UserID); err == nil {
		t.Fatal("Find error must propagate")
	}
	reader.findErr = nil
	result, err := adapter.List(ctx, dao.Query{Page: dto.PageRequest{Page: 3, PageSize: 8}})
	if err != nil || result.Total != 6 || len(result.Items) != 1 || result.Page != 3 || reader.limit != 8 || reader.offset != 16 {
		t.Fatalf("List = %+v, %v reader=%+v", result, err, reader)
	}
	reader.listErr = errors.New("admin list failed")
	if _, err := adapter.List(ctx, dao.Query{}); err == nil {
		t.Fatal("List error must propagate")
	}
	if _, err := (&PlatformAdminDAO{}).Find(ctx, admin.UserID); err == nil {
		t.Fatal("nil reader Find must fail")
	}
	if _, err := (&PlatformAdminDAO{}).List(ctx, dao.Query{}); err == nil {
		t.Fatal("nil reader List must fail")
	}
}
