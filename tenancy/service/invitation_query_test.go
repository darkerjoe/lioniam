// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Tenant invitation query DAO/DTO tests
// +----------------------------------------------------------------------
package service

import (
	"context"
	"testing"

	"github.com/darkerjoe/liongo/ddd/application/dto"
	"github.com/darkerjoe/liongo/ddd/infrastructure/dao"
)

type fakeInvitationDAO struct {
	query dao.Query
}

func (d *fakeInvitationDAO) Find(context.Context, string) (InvitationDTO, error) {
	return InvitationDTO{}, dao.ErrNotFound
}

func (d *fakeInvitationDAO) List(_ context.Context, query dao.Query) (dto.PageResult[InvitationDTO], error) {
	d.query = query
	return dto.PageResult[InvitationDTO]{
		Items: []InvitationDTO{{ID: "invitation-1", TenantID: "tenant-1", Status: "pending", RoleIDs: []string{}}},
		Total: 1, Page: query.Page.Page, PageSize: query.Page.PageSize,
	}, nil
}

func TestInvitationQueryMapsDAOContract(t *testing.T) {
	reader := &fakeInvitationDAO{}
	query, err := NewInvitationQuery(reader)
	if err != nil {
		t.Fatal(err)
	}
	result, err := query.List(context.Background(), ListInvitationsQuery{TenantID: "tenant-1", Status: "pending", Limit: 25, Offset: 50})
	if err != nil {
		t.Fatal(err)
	}
	if reader.query.Page.Page != 3 || reader.query.Page.PageSize != 25 {
		t.Fatalf("page=%+v", reader.query.Page)
	}
	if reader.query.Filters["tenant_id"] != "tenant-1" || reader.query.Filters["status"] != "pending" {
		t.Fatalf("filters=%+v", reader.query.Filters)
	}
	if len(result.Items) != 1 || result.Items[0].ID != "invitation-1" {
		t.Fatalf("result=%+v", result)
	}
}
