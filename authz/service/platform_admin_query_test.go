// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Platform admin query DAO/DTO tests
// +----------------------------------------------------------------------
package service

import (
	"context"
	"testing"

	"github.com/darkerjoe/liongo/ddd/application/dto"
	"github.com/darkerjoe/liongo/ddd/infrastructure/dao"
)

type fakePlatformAdminDAO struct {
	query dao.Query
}

func (d *fakePlatformAdminDAO) Find(context.Context, string) (PlatformAdminDTO, error) {
	return PlatformAdminDTO{}, dao.ErrNotFound
}

func (d *fakePlatformAdminDAO) List(_ context.Context, query dao.Query) (dto.PageResult[PlatformAdminDTO], error) {
	d.query = query
	return dto.PageResult[PlatformAdminDTO]{
		Items: []PlatformAdminDTO{{UserID: "user-1", DisplayName: "Joe", Email: "joe@example.com"}},
		Total: 1, Page: query.Page.Page, PageSize: query.Page.PageSize,
	}, nil
}

func TestPlatformAdminQueryMapsDAOContract(t *testing.T) {
	reader := &fakePlatformAdminDAO{}
	query, err := NewPlatformAdminQuery(reader)
	if err != nil {
		t.Fatal(err)
	}
	result, err := query.List(context.Background(), ListPlatformAdminsQuery{Limit: 1000})
	if err != nil {
		t.Fatal(err)
	}
	if reader.query.Page.Page != 1 || reader.query.Page.PageSize != 1000 {
		t.Fatalf("page=%+v", reader.query.Page)
	}
	if len(result.Items) != 1 || result.Items[0].UserID != "user-1" {
		t.Fatalf("result=%+v", result)
	}
}
