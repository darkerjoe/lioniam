// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Identity read-side DAO adapter coverage tests
// +----------------------------------------------------------------------
package infra

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/darkerjoe/liongo/ddd/application/dto"
	"github.com/darkerjoe/liongo/ddd/infrastructure/dao"
	identitydomain "github.com/darkerjoe/lioniam/identity/domain"
)

type userCoverageReader struct {
	user    identitydomain.User
	findErr error
	listErr error
	search  string
	status  string
	limit   int
	offset  int
	total   int64
}

func (r *userCoverageReader) FindByID(_ context.Context, id string) (identitydomain.User, error) {
	if r.findErr != nil {
		return identitydomain.User{}, r.findErr
	}
	if id != r.user.ID() {
		return identitydomain.User{}, identitydomain.ErrNotFound
	}
	return r.user, nil
}

func (r *userCoverageReader) List(_ context.Context, search, status string, limit, offset int) ([]identitydomain.User, int64, error) {
	r.search, r.status, r.limit, r.offset = search, status, limit, offset
	if r.listErr != nil {
		return nil, 0, r.listErr
	}
	return []identitydomain.User{r.user}, r.total, nil
}

type registrationCoverageReader struct {
	request  identitydomain.RegistrationRequest
	findErr  error
	listErr  error
	status   string
	tenantID string
	limit    int
	offset   int
	total    int64
}

func (r *registrationCoverageReader) FindByID(_ context.Context, id string) (identitydomain.RegistrationRequest, error) {
	if r.findErr != nil {
		return identitydomain.RegistrationRequest{}, r.findErr
	}
	if id != r.request.ID {
		return identitydomain.RegistrationRequest{}, identitydomain.ErrNotFound
	}
	return r.request, nil
}

func (r *registrationCoverageReader) List(_ context.Context, status, tenantID string, limit, offset int) ([]identitydomain.RegistrationRequest, int64, error) {
	r.status, r.tenantID, r.limit, r.offset = status, tenantID, limit, offset
	if r.listErr != nil {
		return nil, 0, r.listErr
	}
	return []identitydomain.RegistrationRequest{r.request}, r.total, nil
}

func TestIdentityUserDAOAdapterCoverage(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	user, err := identitydomain.NewUser(identitydomain.NewUserParams{
		ID: "019b0000-0000-7000-8000-000000006001", Email: "dao-user@example.com",
		DisplayName: "DAO User", Status: identitydomain.UserActive, CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("new user: %v", err)
	}
	reader := &userCoverageReader{user: user, total: 7}
	adapter := NewUserDAO(reader)
	got, err := adapter.Find(ctx, user.ID())
	if err != nil || got.ID != user.ID() || got.Email != user.Email() || got.Status != "active" {
		t.Fatalf("Find = %+v, %v", got, err)
	}
	if _, err := adapter.Find(ctx, "missing"); !errors.Is(err, dao.ErrNotFound) {
		t.Fatalf("missing user err = %v", err)
	}
	reader.findErr = errors.New("user find failed")
	if _, err := adapter.Find(ctx, user.ID()); err == nil {
		t.Fatal("Find error must propagate")
	}
	reader.findErr = nil
	result, err := adapter.List(ctx, dao.Query{
		Filters: map[string]any{"search": "dao", "status": "active"},
		Page:    dto.PageRequest{Page: 2, PageSize: 5},
	})
	if err != nil || result.Total != 7 || len(result.Items) != 1 || result.Page != 2 || result.PageSize != 5 ||
		reader.search != "dao" || reader.status != "active" || reader.limit != 5 || reader.offset != 5 {
		t.Fatalf("List = %+v, %v reader=%+v", result, err, reader)
	}
	reader.listErr = errors.New("user list failed")
	if _, err := adapter.List(ctx, dao.Query{}); err == nil {
		t.Fatal("List error must propagate")
	}
	if _, err := (&UserDAO{}).Find(ctx, user.ID()); err == nil {
		t.Fatal("nil reader Find must fail")
	}
	if _, err := (&UserDAO{}).List(ctx, dao.Query{}); err == nil {
		t.Fatal("nil reader List must fail")
	}
}

func TestIdentityRegistrationDAOAdapterCoverage(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	request := identitydomain.RegistrationRequest{
		ID: "019b0000-0000-7000-8000-000000006002", Email: "dao-registration@example.com",
		DisplayName: "DAO Registration", RequestedTenantID: "tenant-1", SourceAppID: "app-1",
		Status: identitydomain.RegistrationPendingReview, CreatedAt: now, UpdatedAt: now,
	}
	reader := &registrationCoverageReader{request: request, total: 3}
	adapter := NewRegistrationDAO(reader)
	got, err := adapter.Find(ctx, request.ID)
	if err != nil || got.ID != request.ID || got.Email != request.Email || got.Status != string(request.Status) {
		t.Fatalf("Find = %+v, %v", got, err)
	}
	if _, err := adapter.Find(ctx, "missing"); !errors.Is(err, dao.ErrNotFound) {
		t.Fatalf("missing registration err = %v", err)
	}
	reader.findErr = errors.New("registration find failed")
	if _, err := adapter.Find(ctx, request.ID); err == nil {
		t.Fatal("Find error must propagate")
	}
	reader.findErr = nil
	result, err := adapter.List(ctx, dao.Query{
		Filters: map[string]any{"status": "pending_review", "tenant_id": "tenant-1"},
		Page:    dto.PageRequest{Page: 1, PageSize: 10},
	})
	if err != nil || result.Total != 3 || len(result.Items) != 1 || reader.status != "pending_review" ||
		reader.tenantID != "tenant-1" || reader.limit != 10 || reader.offset != 0 {
		t.Fatalf("List = %+v, %v reader=%+v", result, err, reader)
	}
	reader.listErr = errors.New("registration list failed")
	if _, err := adapter.List(ctx, dao.Query{}); err == nil {
		t.Fatal("List error must propagate")
	}
	if _, err := (&RegistrationDAO{}).Find(ctx, request.ID); err == nil {
		t.Fatal("nil reader Find must fail")
	}
	if _, err := (&RegistrationDAO{}).List(ctx, dao.Query{}); err == nil {
		t.Fatal("nil reader List must fail")
	}
}
