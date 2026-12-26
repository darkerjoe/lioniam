// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Application request query DAO/DTO tests
// +----------------------------------------------------------------------
package service

import (
	"context"
	"testing"

	"github.com/darkerjoe/liongo/ddd/application/dto"
	"github.com/darkerjoe/liongo/ddd/infrastructure/dao"
)

type fakeApplicationRequestDAO struct {
	query dao.Query
}

func (d *fakeApplicationRequestDAO) Find(context.Context, string) (ApplicationRequestDTO, error) {
	return ApplicationRequestDTO{}, dao.ErrNotFound
}

func (d *fakeApplicationRequestDAO) List(_ context.Context, query dao.Query) (dto.PageResult[ApplicationRequestDTO], error) {
	d.query = query
	return dto.PageResult[ApplicationRequestDTO]{
		Items: []ApplicationRequestDTO{{ID: "request-1", Name: "Demo", Status: "pending_review"}},
		Total: 1, Page: query.Page.Page, PageSize: query.Page.PageSize,
	}, nil
}

func TestApplicationRequestQueryMapsDAOContract(t *testing.T) {
	reader := &fakeApplicationRequestDAO{}
	query, err := NewApplicationRequestQuery(reader)
	if err != nil {
		t.Fatal(err)
	}
	result, err := query.List(context.Background(), ListApplicationRequestsQuery{Status: "pending_review", Limit: 25, Offset: 50})
	if err != nil {
		t.Fatal(err)
	}
	if reader.query.Page.Page != 3 || reader.query.Page.PageSize != 25 {
		t.Fatalf("page=%+v", reader.query.Page)
	}
	if reader.query.Filters["status"] != "pending_review" {
		t.Fatalf("filters=%+v", reader.query.Filters)
	}
	if len(result.Items) != 1 || result.Items[0].ID != "request-1" {
		t.Fatalf("result=%+v", result)
	}
}

func TestApplicationRequestQueryRejectsInvalidStatus(t *testing.T) {
	query, err := NewApplicationRequestQuery(&fakeApplicationRequestDAO{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := query.List(context.Background(), ListApplicationRequestsQuery{Status: "unknown"}); err == nil {
		t.Fatal("invalid status must be rejected")
	}
}
