// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Registration query DAO/DTO tests
// +----------------------------------------------------------------------
package service

import (
	"context"
	"testing"

	"github.com/darkerjoe/liongo/ddd/application/dto"
	"github.com/darkerjoe/liongo/ddd/infrastructure/dao"
)

type fakeRegistrationDAO struct {
	query dao.Query
}

func (d *fakeRegistrationDAO) Find(context.Context, string) (RegistrationRequestDTO, error) {
	return RegistrationRequestDTO{}, dao.ErrNotFound
}

func (d *fakeRegistrationDAO) List(_ context.Context, query dao.Query) (dto.PageResult[RegistrationRequestDTO], error) {
	d.query = query
	return dto.PageResult[RegistrationRequestDTO]{
		Items: []RegistrationRequestDTO{{ID: "registration-1", Email: "joe@example.com", Status: "pending_review"}},
		Total: 1, Page: query.Page.Page, PageSize: query.Page.PageSize,
	}, nil
}

func TestRegistrationQueryMapsDAOContract(t *testing.T) {
	reader := &fakeRegistrationDAO{}
	query, err := NewRegistrationQuery(reader)
	if err != nil {
		t.Fatal(err)
	}
	result, err := query.List(context.Background(), ListRegistrationRequestsQuery{Status: "pending_review", TenantID: "11111111-1111-1111-1111-111111111111", Limit: 25, Offset: 50})
	if err != nil {
		t.Fatal(err)
	}
	if reader.query.Page.Page != 3 || reader.query.Page.PageSize != 25 {
		t.Fatalf("page=%+v", reader.query.Page)
	}
	if reader.query.Filters["status"] != "pending_review" || reader.query.Filters["tenant_id"] != "11111111-1111-1111-1111-111111111111" {
		t.Fatalf("filters=%+v", reader.query.Filters)
	}
	if len(result.Items) != 1 || result.Items[0].ID != "registration-1" {
		t.Fatalf("result=%+v", result)
	}
}

func TestRegistrationQueryRejectsInvalidStatus(t *testing.T) {
	query, err := NewRegistrationQuery(&fakeRegistrationDAO{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := query.List(context.Background(), ListRegistrationRequestsQuery{Status: "unknown"}); err == nil {
		t.Fatal("invalid status must be rejected")
	}
}
