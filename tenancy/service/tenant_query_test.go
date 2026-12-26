// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Tenant query DAO/DTO tests
// +----------------------------------------------------------------------
package service

import (
	"context"
	"testing"

	"github.com/darkerjoe/liongo/ddd/application/dto"
	"github.com/darkerjoe/liongo/ddd/infrastructure/dao"
)

type fakeTenantDAO struct {
	query dao.Query
}

func (d *fakeTenantDAO) Find(context.Context, string) (TenantDTO, error) {
	return TenantDTO{}, dao.ErrNotFound
}

func (d *fakeTenantDAO) List(_ context.Context, query dao.Query) (dto.PageResult[TenantDTO], error) {
	d.query = query
	return dto.PageResult[TenantDTO]{
		Items: []TenantDTO{{ID: "tenant-1", Name: "Acme", Slug: "acme", Status: "active"}},
		Total: 1, Page: query.Page.Page, PageSize: query.Page.PageSize,
	}, nil
}

func TestTenantQueryMapsDAOContract(t *testing.T) {
	reader := &fakeTenantDAO{}
	query, err := NewTenantQuery(reader)
	if err != nil {
		t.Fatal(err)
	}
	result, err := query.List(context.Background(), ListTenantsQuery{Status: "active", Limit: 25, Offset: 50})
	if err != nil {
		t.Fatal(err)
	}
	if reader.query.Page.Page != 3 || reader.query.Page.PageSize != 25 {
		t.Fatalf("page=%+v", reader.query.Page)
	}
	if reader.query.Filters["status"] != "active" {
		t.Fatalf("filters=%+v", reader.query.Filters)
	}
	if len(result.Items) != 1 || result.Items[0].ID != "tenant-1" || result.Items[0].Status != "active" {
		t.Fatalf("result=%+v", result)
	}
}
