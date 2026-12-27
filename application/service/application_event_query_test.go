// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Application event history query tests
// +----------------------------------------------------------------------
package service

import (
	"context"
	"testing"

	"github.com/darkerjoe/liongo/ddd/application/dto"
	"github.com/darkerjoe/liongo/ddd/infrastructure/dao"
)

type fakeApplicationEventDAO struct {
	query dao.Query
}

func (d *fakeApplicationEventDAO) Find(context.Context, string) (ApplicationEventDTO, error) {
	return ApplicationEventDTO{}, dao.ErrNotFound
}

func (d *fakeApplicationEventDAO) List(_ context.Context, query dao.Query) (dto.PageResult[ApplicationEventDTO], error) {
	d.query = query
	return dto.PageResult[ApplicationEventDTO]{
		Items: []ApplicationEventDTO{{EventHistoryDTO: EventHistoryDTO{EventID: "event-1", AggregateType: "application"}, AppID: "app-1"}},
		Total: 1, Page: query.Page.Page, PageSize: query.Page.PageSize,
	}, nil
}

func TestApplicationEventQueryMapsDAOContract(t *testing.T) {
	reader := &fakeApplicationEventDAO{}
	query, err := NewApplicationEventQuery(reader)
	if err != nil {
		t.Fatal(err)
	}
	result, err := query.List(context.Background(), ListApplicationEventsQuery{AppID: "app-1", EventType: "created", Limit: 25, Offset: 50})
	if err != nil {
		t.Fatal(err)
	}
	if reader.query.Page.Page != 3 || reader.query.Page.PageSize != 25 {
		t.Fatalf("page=%+v", reader.query.Page)
	}
	if reader.query.Filters["aggregate_type"] != "application" || reader.query.Filters["aggregate_id"] != "app-1" || reader.query.Filters["event_type"] != "created" {
		t.Fatalf("filters=%+v", reader.query.Filters)
	}
	if len(result.Items) != 1 || result.Items[0].EventID != "event-1" || result.Items[0].AppID != "app-1" {
		t.Fatalf("result=%+v", result)
	}
}
