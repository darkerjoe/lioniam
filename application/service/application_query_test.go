// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Application query DAO/DTO tests
// +----------------------------------------------------------------------
package service

import (
	"context"
	"testing"

	"github.com/darkerjoe/liongo/ddd/application/dto"
	"github.com/darkerjoe/liongo/ddd/infrastructure/dao"
)

type fakeApplicationDAO struct {
	query dao.Query
}

func (d *fakeApplicationDAO) Find(context.Context, string) (ApplicationDTO, error) {
	return ApplicationDTO{}, dao.ErrNotFound
}

func (d *fakeApplicationDAO) List(_ context.Context, query dao.Query) (dto.PageResult[ApplicationDTO], error) {
	d.query = query
	return dto.PageResult[ApplicationDTO]{
		Items: []ApplicationDTO{{AppID: "app-1", Slug: "demo", Name: "Demo", Status: "active"}},
		Total: 1, Page: query.Page.Page, PageSize: query.Page.PageSize,
	}, nil
}

func TestApplicationQueryMapsDAOContract(t *testing.T) {
	reader := &fakeApplicationDAO{}
	query, err := NewApplicationQuery(reader)
	if err != nil {
		t.Fatal(err)
	}
	result, err := query.List(context.Background(), ListApplicationsQuery{Status: "active", Limit: 25, Offset: 50})
	if err != nil {
		t.Fatal(err)
	}
	if reader.query.Page.Page != 3 || reader.query.Page.PageSize != 25 {
		t.Fatalf("page=%+v", reader.query.Page)
	}
	if reader.query.Filters["status"] != "active" {
		t.Fatalf("filters=%+v", reader.query.Filters)
	}
	if len(result.Items) != 1 || result.Items[0].AppID != "app-1" {
		t.Fatalf("result=%+v", result)
	}
}

func TestApplicationQueryRejectsInvalidStatus(t *testing.T) {
	query, err := NewApplicationQuery(&fakeApplicationDAO{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := query.List(context.Background(), ListApplicationsQuery{Status: "unknown"}); err == nil {
		t.Fatal("invalid status must be rejected")
	}
}
