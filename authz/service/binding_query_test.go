// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Role binding query DAO/DTO tests
// +----------------------------------------------------------------------
package service

import (
	"context"
	"testing"

	"github.com/darkerjoe/liongo/ddd/application/dto"
	"github.com/darkerjoe/liongo/ddd/infrastructure/dao"
)

type fakeRoleBindingDAO struct {
	query dao.Query
}

func (d *fakeRoleBindingDAO) Find(context.Context, string) (RoleBindingDTO, error) {
	return RoleBindingDTO{}, dao.ErrNotFound
}

func (d *fakeRoleBindingDAO) List(_ context.Context, query dao.Query) (dto.PageResult[RoleBindingDTO], error) {
	d.query = query
	return dto.PageResult[RoleBindingDTO]{
		Items: []RoleBindingDTO{{ID: "binding-1", TenantID: "tenant-1", RoleID: "role-1"}},
		Total: 1, Page: query.Page.Page, PageSize: query.Page.PageSize,
	}, nil
}

func TestRoleBindingQueryMapsDAOContract(t *testing.T) {
	reader := &fakeRoleBindingDAO{}
	query, err := NewRoleBindingQuery(reader)
	if err != nil {
		t.Fatal(err)
	}
	result, err := query.List(context.Background(), ListRoleBindingsQuery{
		TenantID: "tenant-1", SubjectID: "user-1", RoleID: "role-1", Limit: 25, Offset: 50,
	})
	if err != nil {
		t.Fatal(err)
	}
	if reader.query.Page.Page != 3 || reader.query.Page.PageSize != 25 {
		t.Fatalf("page=%+v", reader.query.Page)
	}
	if reader.query.Filters["tenant_id"] != "tenant-1" || reader.query.Filters["subject_id"] != "user-1" || reader.query.Filters["role_id"] != "role-1" {
		t.Fatalf("filters=%+v", reader.query.Filters)
	}
	if len(result.Items) != 1 || result.Items[0].ID != "binding-1" {
		t.Fatalf("result=%+v", result)
	}
}
