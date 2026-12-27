// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Tenant member query DAO/DTO tests
// +----------------------------------------------------------------------
package service

import (
	"context"
	"testing"

	"github.com/darkerjoe/liongo/ddd/application/dto"
	"github.com/darkerjoe/liongo/ddd/infrastructure/dao"
	tenancydomain "github.com/darkerjoe/lioniam/tenancy/domain"
)

type fakeMemberDAO struct {
	query dao.Query
}

func (d *fakeMemberDAO) Find(context.Context, string) (MemberDTO, error) {
	return MemberDTO{}, dao.ErrNotFound
}

func (d *fakeMemberDAO) List(_ context.Context, query dao.Query) (dto.PageResult[MemberDTO], error) {
	d.query = query
	return dto.PageResult[MemberDTO]{
		Items: []MemberDTO{{ID: "member-1", TenantID: "tenant-1", UserID: "user-1"}},
		Total: 1, Page: query.Page.Page, PageSize: query.Page.PageSize,
	}, nil
}

type fakeMemberTenantRepo struct{}

func (fakeMemberTenantRepo) Create(context.Context, tenancydomain.Tenant) error { return nil }
func (fakeMemberTenantRepo) Update(context.Context, tenancydomain.Tenant) error { return nil }
func (fakeMemberTenantRepo) FindByID(context.Context, string) (tenancydomain.Tenant, error) {
	return tenancydomain.Tenant{}, nil
}
func (fakeMemberTenantRepo) FindBySlug(context.Context, string) (tenancydomain.Tenant, error) {
	return tenancydomain.Tenant{}, nil
}
func (fakeMemberTenantRepo) List(context.Context, string, int, int) ([]tenancydomain.Tenant, int64, error) {
	return nil, 0, nil
}

func TestMemberQueryMapsDAOContract(t *testing.T) {
	reader := &fakeMemberDAO{}
	query, err := NewMemberQuery(reader, fakeMemberTenantRepo{})
	if err != nil {
		t.Fatal(err)
	}
	result, err := query.List(context.Background(), ListMembersQuery{TenantID: "tenant-1", Limit: 25, Offset: 50})
	if err != nil {
		t.Fatal(err)
	}
	if reader.query.Page.Page != 3 || reader.query.Page.PageSize != 25 {
		t.Fatalf("page=%+v", reader.query.Page)
	}
	if reader.query.Filters["tenant_id"] != "tenant-1" {
		t.Fatalf("filters=%+v", reader.query.Filters)
	}
	if len(result.Items) != 1 || result.Items[0].ID != "member-1" {
		t.Fatalf("result=%+v", result)
	}
}
