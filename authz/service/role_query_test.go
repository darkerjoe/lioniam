// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Role query DAO/DTO tests
// +----------------------------------------------------------------------
package service

import (
	"context"
	"testing"

	"github.com/darkerjoe/liongo/ddd/application/dto"
	"github.com/darkerjoe/liongo/ddd/infrastructure/dao"
)

type fakeRoleDAO struct {
	query dao.Query
}

func (d *fakeRoleDAO) Find(context.Context, string) (RoleDTO, error) {
	return RoleDTO{}, dao.ErrNotFound
}

func (d *fakeRoleDAO) List(_ context.Context, query dao.Query) (dto.PageResult[RoleDTO], error) {
	d.query = query
	return dto.PageResult[RoleDTO]{
		Items: []RoleDTO{{ID: "role-1", TenantID: "tenant-1", Code: "owner", Name: "Owner"}},
		Total: 1, Page: query.Page.Page, PageSize: query.Page.PageSize,
	}, nil
}

func TestRoleQueryMapsDAOContract(t *testing.T) {
	reader := &fakeRoleDAO{}
	query, err := NewRoleQuery(reader)
	if err != nil {
		t.Fatal(err)
	}
	result, err := query.List(context.Background(), ListRolesQuery{TenantID: "tenant-1", Limit: 25, Offset: 50})
	if err != nil {
		t.Fatal(err)
	}
	if reader.query.Page.Page != 3 || reader.query.Page.PageSize != 25 {
		t.Fatalf("page=%+v", reader.query.Page)
	}
	if reader.query.Filters["tenant_id"] != "tenant-1" {
		t.Fatalf("filters=%+v", reader.query.Filters)
	}
	if len(result.Items) != 1 || result.Items[0].ID != "role-1" {
		t.Fatalf("result=%+v", result)
	}
}
