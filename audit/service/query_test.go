// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Audit query DAO/DTO tests
// +----------------------------------------------------------------------
package service

import (
	"context"
	"testing"
	"time"

	"github.com/darkerjoe/liongo/ddd/application/dto"
	"github.com/darkerjoe/liongo/ddd/infrastructure/dao"
	auditdomain "github.com/darkerjoe/lioniam/audit/domain"
)

type fakeAuditDAO struct {
	query dao.Query
}

func (d *fakeAuditDAO) Find(context.Context, string) (AuditEventDTO, error) {
	return AuditEventDTO{}, dao.ErrNotFound
}

func (d *fakeAuditDAO) List(_ context.Context, query dao.Query) (dto.PageResult[AuditEventDTO], error) {
	d.query = query
	return dto.PageResult[AuditEventDTO]{
		Items: []AuditEventDTO{NewAuditEventDTO(auditdomain.AuditEvent{
			ID: "event-1", ActorType: "user", Action: "projection.rebuild", Result: "success",
		})},
		Total: 1, Page: query.Page.Page, PageSize: query.Page.PageSize,
	}, nil
}

func TestQueryServiceMapsDAOContract(t *testing.T) {
	reader := &fakeAuditDAO{}
	service, err := NewQueryService(reader)
	if err != nil {
		t.Fatal(err)
	}
	page := 3
	size := 25
	from := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	result, err := service.List(context.Background(), auditdomain.AuditFilter{
		TenantID: "tenant-1", ActorType: "user", ActorID: "user-1", Action: "projection.rebuild",
		From: &from, Limit: size, Offset: (page - 1) * size,
	})
	if err != nil {
		t.Fatal(err)
	}
	if reader.query.Page.Page != page || reader.query.Page.PageSize != size {
		t.Fatalf("page=%+v", reader.query.Page)
	}
	if reader.query.Filters["tenant_id"] != "tenant-1" || reader.query.Filters["actor_type"] != "user" {
		t.Fatalf("filters=%+v", reader.query.Filters)
	}
	if reader.query.Filters["from"] != from {
		t.Fatalf("from=%v", reader.query.Filters["from"])
	}
	if len(result.Items) != 1 || result.Items[0].ID != "event-1" || result.Items[0].ActorID != nil {
		t.Fatalf("result=%+v", result)
	}
}
