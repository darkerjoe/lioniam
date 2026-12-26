// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: User query DAO/DTO tests
// +----------------------------------------------------------------------
package service

import (
	"context"
	"testing"

	"github.com/darkerjoe/liongo/ddd/application/dto"
	"github.com/darkerjoe/liongo/ddd/infrastructure/dao"
)

type fakeUserDAO struct {
	query dao.Query
}

func (d *fakeUserDAO) Find(context.Context, string) (UserDTO, error) {
	return UserDTO{}, dao.ErrNotFound
}

func (d *fakeUserDAO) List(_ context.Context, query dao.Query) (dto.PageResult[UserDTO], error) {
	d.query = query
	return dto.PageResult[UserDTO]{
		Items: []UserDTO{{ID: "user-1", Email: "joe@example.com", Status: "active"}},
		Total: 1, Page: query.Page.Page, PageSize: query.Page.PageSize,
	}, nil
}

func TestUserQueryMapsDAOContract(t *testing.T) {
	reader := &fakeUserDAO{}
	query, err := NewUserQuery(reader)
	if err != nil {
		t.Fatal(err)
	}
	result, err := query.List(context.Background(), ListUsersQuery{Search: "joe", Status: "active", Limit: 25, Offset: 25})
	if err != nil {
		t.Fatal(err)
	}
	if reader.query.Page.Page != 2 || reader.query.Page.PageSize != 25 {
		t.Fatalf("page=%+v", reader.query.Page)
	}
	if reader.query.Filters["search"] != "joe" || reader.query.Filters["status"] != "active" {
		t.Fatalf("filters=%+v", reader.query.Filters)
	}
	if len(result.Items) != 1 || result.Items[0].ID != "user-1" {
		t.Fatalf("result=%+v", result)
	}
}

func TestUserQueryRejectsInvalidStatus(t *testing.T) {
	query, err := NewUserQuery(&fakeUserDAO{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := query.List(context.Background(), ListUsersQuery{Status: "unknown"}); err == nil {
		t.Fatal("invalid status must be rejected")
	}
}
