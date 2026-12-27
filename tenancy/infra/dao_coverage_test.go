// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Tenancy read-side DAO adapter coverage tests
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
	identityinfra "github.com/darkerjoe/lioniam/identity/infra"
	"github.com/darkerjoe/lioniam/platform/ids"
	"github.com/darkerjoe/lioniam/tenancy/domain"
)

type tenantCoverageReader struct {
	tenant  domain.Tenant
	findErr error
	listErr error
	status  string
	limit   int
	offset  int
	total   int64
}

func (r *tenantCoverageReader) FindByID(_ context.Context, id string) (domain.Tenant, error) {
	if r.findErr != nil {
		return domain.Tenant{}, r.findErr
	}
	if id != r.tenant.ID() {
		return domain.Tenant{}, domain.ErrNotFound
	}
	return r.tenant, nil
}

func (r *tenantCoverageReader) List(_ context.Context, status string, limit, offset int) ([]domain.Tenant, int64, error) {
	r.status, r.limit, r.offset = status, limit, offset
	if r.listErr != nil {
		return nil, 0, r.listErr
	}
	return []domain.Tenant{r.tenant}, r.total, nil
}

type invitationCoverageReader struct {
	invitation domain.Invitation
	roleIDs    []string
	findErr    error
	listErr    error
	roleErr    error
	tenantID   string
	status     string
	limit      int
	offset     int
	total      int64
}

func (r *invitationCoverageReader) FindByID(_ context.Context, id string) (domain.Invitation, error) {
	if r.findErr != nil {
		return domain.Invitation{}, r.findErr
	}
	if id != r.invitation.ID {
		return domain.Invitation{}, domain.ErrNotFound
	}
	return r.invitation, nil
}

func (r *invitationCoverageReader) List(_ context.Context, tenantID, status string, limit, offset int) ([]domain.Invitation, int64, error) {
	r.tenantID, r.status, r.limit, r.offset = tenantID, status, limit, offset
	if r.listErr != nil {
		return nil, 0, r.listErr
	}
	return []domain.Invitation{r.invitation}, r.total, nil
}

func (r *invitationCoverageReader) RoleIDs(context.Context, string) ([]string, error) {
	if r.roleErr != nil {
		return nil, r.roleErr
	}
	return r.roleIDs, nil
}

func tenancyDAOFixture(t *testing.T) (domain.Tenant, domain.Invitation) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	tenant, err := domain.NewTenant(domain.NewTenantParams{
		ID: "019b0000-0000-7000-8000-000000009001", Name: "DAO Tenant", Slug: "dao-tenant",
		Status: domain.TenantActive, CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("new tenant: %v", err)
	}
	invitation := domain.Invitation{
		ID: "019b0000-0000-7000-8000-000000009002", TenantID: tenant.ID(),
		Email: "dao-invite@example.com", TokenHash: "dao-token-hash", Status: domain.InvitationPending,
		ExpiresAt: now.Add(time.Hour), CreatedAt: now,
	}
	return tenant, invitation
}

func TestTenantDAOAdapterCoverage(t *testing.T) {
	ctx := context.Background()
	tenant, _ := tenancyDAOFixture(t)
	reader := &tenantCoverageReader{tenant: tenant, total: 5}
	adapter := NewTenantDAO(reader)
	if got, err := adapter.Find(ctx, tenant.ID()); err != nil || got.ID != tenant.ID() || got.Slug != "dao-tenant" {
		t.Fatalf("Find = %+v, %v", got, err)
	}
	if _, err := adapter.Find(ctx, "not-found"); !errors.Is(err, dao.ErrNotFound) {
		t.Fatalf("missing Find err = %v", err)
	}
	reader.findErr = errors.New("tenant repository failed")
	if _, err := adapter.Find(ctx, tenant.ID()); err == nil {
		t.Fatal("Find repository error must propagate")
	}
	reader.findErr = nil
	result, err := adapter.List(ctx, dao.Query{
		Filters: map[string]any{"status": "active"}, Page: dto.PageRequest{Page: 2, PageSize: 5},
	})
	if err != nil || result.Total != 5 || len(result.Items) != 1 || result.Page != 2 || result.PageSize != 5 {
		t.Fatalf("List = %+v, %v", result, err)
	}
	if reader.status != "active" || reader.limit != 5 || reader.offset != 5 {
		t.Fatalf("List reader args status=%q limit=%d offset=%d", reader.status, reader.limit, reader.offset)
	}
	reader.listErr = errors.New("tenant list failed")
	if _, err := adapter.List(ctx, dao.Query{}); err == nil {
		t.Fatal("List repository error must propagate")
	}
	if _, err := (&TenantDAO{}).Find(ctx, tenant.ID()); err == nil {
		t.Fatal("tenant DAO without reader must fail Find")
	}
	if _, err := (&TenantDAO{}).List(ctx, dao.Query{}); err == nil {
		t.Fatal("tenant DAO without reader must fail List")
	}
}

func TestInvitationDAOAdapterCoverage(t *testing.T) {
	ctx := context.Background()
	_, invitation := tenancyDAOFixture(t)
	reader := &invitationCoverageReader{invitation: invitation, roleIDs: []string{"role-1"}, total: 3}
	adapter := NewInvitationDAO(reader)
	if got, err := adapter.Find(ctx, invitation.ID); err != nil || got.ID != invitation.ID || len(got.RoleIDs) != 1 {
		t.Fatalf("Find = %+v, %v", got, err)
	}
	if _, err := adapter.Find(ctx, "not-found"); !errors.Is(err, dao.ErrNotFound) {
		t.Fatalf("missing Find err = %v", err)
	}
	reader.findErr = errors.New("invitation repository failed")
	if _, err := adapter.Find(ctx, invitation.ID); err == nil {
		t.Fatal("Find repository error must propagate")
	}
	reader.findErr = nil
	reader.roleErr = errors.New("role lookup failed")
	if _, err := adapter.Find(ctx, invitation.ID); err == nil {
		t.Fatal("Find role lookup error must propagate")
	}
	reader.roleErr = nil
	result, err := adapter.List(ctx, dao.Query{
		Filters: map[string]any{"tenant_id": invitation.TenantID, "status": "pending"},
		Page:    dto.PageRequest{Page: 2, PageSize: 10},
	})
	if err != nil || result.Total != 3 || len(result.Items) != 1 || result.Page != 2 || len(result.Items[0].RoleIDs) != 1 {
		t.Fatalf("List = %+v, %v", result, err)
	}
	if reader.tenantID != invitation.TenantID || reader.status != "pending" || reader.limit != 10 || reader.offset != 10 {
		t.Fatalf("List reader args tenant=%q status=%q limit=%d offset=%d", reader.tenantID, reader.status, reader.limit, reader.offset)
	}
	reader.listErr = errors.New("invitation list failed")
	if _, err := adapter.List(ctx, dao.Query{}); err == nil {
		t.Fatal("List repository error must propagate")
	}
	reader.listErr = nil
	reader.roleErr = errors.New("role list failed")
	if _, err := adapter.List(ctx, dao.Query{}); err == nil {
		t.Fatal("List role lookup error must propagate")
	}
	if _, err := (&InvitationDAO{}).Find(ctx, invitation.ID); err == nil {
		t.Fatal("invitation DAO without reader must fail Find")
	}
	if _, err := (&InvitationDAO{}).List(ctx, dao.Query{}); err == nil {
		t.Fatal("invitation DAO without reader must fail List")
	}
}

func TestMemberDAOAdapterCoverage(t *testing.T) {
	ctx := context.Background()
	pool := openTenancyCoveragePool(t, ctx)
	now := time.Now().UTC().Truncate(time.Second)
	userID := ids.MustNew()
	user, err := identitydomain.NewUser(identitydomain.NewUserParams{
		ID: userID, Email: "member-dao-" + userID + "@example.com", DisplayName: "Member DAO User",
		Status: identitydomain.UserActive, CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("new user: %v", err)
	}
	if err := identityinfra.NewUserStore(pool).Create(ctx, user); err != nil {
		t.Fatalf("create user: %v", err)
	}
	tenantID := ids.MustNew()
	tenant, err := domain.NewTenant(domain.NewTenantParams{
		ID: tenantID, Name: "Member DAO Tenant", Slug: "member-dao-" + tenantID,
		Status: domain.TenantActive, CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("new tenant: %v", err)
	}
	if err := NewTenantStore(pool).Create(ctx, tenant); err != nil {
		t.Fatalf("create tenant: %v", err)
	}
	membershipID := ids.MustNew()
	if err := NewMembershipStore(pool).Create(ctx, domain.Membership{
		ID: membershipID, TenantID: tenantID, UserID: userID, Status: domain.MembershipActive,
		IsHome: true, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("create membership: %v", err)
	}
	adapter := NewMemberDAO(NewMembershipStore(pool))
	got, err := adapter.Find(ctx, membershipID)
	if err != nil || got.ID != membershipID || got.UserID != userID || got.User.Email != user.Email() || got.Status != "active" {
		t.Fatalf("Find = %+v, %v", got, err)
	}
	if _, err := adapter.Find(ctx, ids.MustNew()); !errors.Is(err, dao.ErrNotFound) {
		t.Fatalf("missing member err = %v", err)
	}
	result, err := adapter.List(ctx, dao.Query{
		Filters: map[string]any{"tenant_id": tenantID}, Page: dto.PageRequest{Page: 1, PageSize: 10},
	})
	if err != nil || result.Total != 1 || len(result.Items) != 1 || result.Items[0].ID != membershipID {
		t.Fatalf("List = %+v, %v", result, err)
	}
	empty, err := adapter.List(ctx, dao.Query{
		Filters: map[string]any{"tenant_id": ids.MustNew()}, Page: dto.PageRequest{Page: 1, PageSize: 10},
	})
	if err != nil || empty.Total != 0 || len(empty.Items) != 0 {
		t.Fatalf("empty List = %+v, %v", empty, err)
	}
	if _, err := (&MemberDAO{}).Find(ctx, membershipID); err == nil {
		t.Fatal("member DAO without store must fail Find")
	}
	if _, err := (&MemberDAO{}).List(ctx, dao.Query{}); err == nil {
		t.Fatal("member DAO without store must fail List")
	}
	if _, err := NewMemberDAO(&MembershipStore{}).Find(ctx, membershipID); err == nil {
		t.Fatal("member DAO without pool must fail Find")
	}
	if _, err := NewMemberDAO(&MembershipStore{}).List(ctx, dao.Query{}); err == nil {
		t.Fatal("member DAO without pool must fail List")
	}
}
