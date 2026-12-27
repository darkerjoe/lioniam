// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Resource grant query DAO/DTO tests
// +----------------------------------------------------------------------
package service

import (
	"context"
	"testing"

	"github.com/darkerjoe/liongo/ddd/application/dto"
	"github.com/darkerjoe/liongo/ddd/infrastructure/dao"
)

type fakeGrantDAO struct {
	query dao.Query
}

func (d *fakeGrantDAO) Find(context.Context, string) (ResourceGrantDTO, error) {
	return ResourceGrantDTO{}, dao.ErrNotFound
}

func (d *fakeGrantDAO) List(_ context.Context, query dao.Query) (dto.PageResult[ResourceGrantDTO], error) {
	d.query = query
	return dto.PageResult[ResourceGrantDTO]{
		Items: []ResourceGrantDTO{{ID: "grant-1", TenantID: "tenant-1", PermissionKey: "task.read"}},
		Total: 1, Page: query.Page.Page, PageSize: query.Page.PageSize,
	}, nil
}

func TestGrantQueryMapsDAOContract(t *testing.T) {
	reader := &fakeGrantDAO{}
	query, err := NewGrantQuery(reader)
	if err != nil {
		t.Fatal(err)
	}
	result, err := query.List(context.Background(), ListAdminGrantsQuery{TenantID: "tenant-1", Limit: 25, Offset: 50})
	if err != nil {
		t.Fatal(err)
	}
	if reader.query.Page.Page != 3 || reader.query.Page.PageSize != 25 {
		t.Fatalf("page=%+v", reader.query.Page)
	}
	if reader.query.Filters["tenant_id"] != "tenant-1" {
		t.Fatalf("filters=%+v", reader.query.Filters)
	}
	if len(result.Items) != 1 || result.Items[0].ID != "grant-1" {
		t.Fatalf("result=%+v", result)
	}
}
