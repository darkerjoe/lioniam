// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Application service DTO, query, and audit helper coverage tests
// +----------------------------------------------------------------------
package service

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/darkerjoe/lioniam/application/domain"
	auditdomain "github.com/darkerjoe/lioniam/audit/domain"
)

func TestApplicationServiceQueryNamesAndConstructors(t *testing.T) {
	if (ListApplicationsQuery{}).QueryName() != "application.applications.list" {
		t.Fatal("unexpected application query name")
	}
	if (ListApplicationRequestsQuery{}).QueryName() != "application.requests.list" {
		t.Fatal("unexpected request query name")
	}
	if (ListApplicationEventsQuery{}).QueryName() != "application.events.list" {
		t.Fatal("unexpected event query name")
	}
	if _, err := NewApplicationQuery(nil); err == nil {
		t.Fatal("nil application DAO must fail")
	}
	if _, err := NewApplicationRequestQuery(nil); err == nil {
		t.Fatal("nil request DAO must fail")
	}
	if _, err := NewApplicationEventQuery(nil); err == nil {
		t.Fatal("nil event DAO must fail")
	}
	query, err := NewApplicationQuery(&fakeApplicationDAO{})
	if err != nil {
		t.Fatalf("new application query: %v", err)
	}
	if _, err := query.List(context.Background(), ListApplicationsQuery{Limit: 0, Offset: -1}); err != nil {
		t.Fatalf("default page List: %v", err)
	}
	if _, err := query.List(context.Background(), ListApplicationsQuery{Limit: 500, Offset: 0}); err != nil {
		t.Fatalf("large page List: %v", err)
	}
}

func TestApplicationServiceDTOMappersAndAuditCoverage(t *testing.T) {
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	record := domain.EventHistoryRecord{
		EventID: "event-1", AggregateType: "application", AggregateID: "app-1",
		EventType: "ApplicationCreated", Payload: []byte(`{"name":"app"}`), OccurredAt: now,
		ProjectedAt: now,
	}
	dto := EventHistoryDTOFrom(record)
	if dto.EventID != record.EventID || dto.AggregateType != record.AggregateType ||
		dto.AggregateID != record.AggregateID || dto.EventType != record.EventType ||
		string(dto.Payload) != string(record.Payload) {
		t.Fatalf("EventHistoryDTOFrom = %+v", dto)
	}
	requestParams := domain.NewApplicationRequestParams{
		ID: "019b0000-0000-7000-8000-000000008001", ApplicantUserID: "019b0000-0000-7000-8000-000000008002",
		Name: "Requested", Slug: "requested", RedirectURIs: []string{"https://requested.example.com/callback"},
		AllowedGrantTypes: []string{"authorization_code"}, AllowedScopes: []string{"openid"},
		Status: domain.RequestPendingReview, PermissionCatalog: domain.CatalogDraft{
			ResourceTypes: []domain.CatalogResourceType{{Key: "document"}},
			Permissions:   []domain.CatalogPermission{{Resource: "document", Action: "read"}},
		},
		CreatedAt: now, UpdatedAt: now,
	}
	request, err := domain.NewApplicationRequest(requestParams)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	requestDTO := ApplicationRequestDTOFrom(request)
	if requestDTO.ID != request.ID() || requestDTO.ApplicantUserID != request.ApplicantUserID() ||
		requestDTO.Status != string(request.Status()) || len(requestDTO.RedirectURIs) != 1 ||
		requestDTO.PermissionCatalog == nil || requestDTO.ReviewerUserID != nil {
		t.Fatalf("ApplicationRequestDTOFrom = %+v", requestDTO)
	}
	audit := &fakeAppSvcAudit{}
	svc := &Service{opts: Options{Audit: audit}}
	if err := svc.recordAudit(context.Background(), auditdomain.AuditEvent{OccurredAt: now}); err != nil {
		t.Fatalf("recordAudit defaults: %v", err)
	}
	if len(audit.events) != 1 || audit.events[0].ID == "" ||
		audit.events[0].OccurredAt.IsZero() || audit.events[0].Result != "success" ||
		string(audit.events[0].Metadata) != `{}` {
		t.Fatalf("default audit = %+v", audit.events)
	}
	audit.err = errors.New("audit failed")
	if err := svc.recordAudit(context.Background(), auditdomain.AuditEvent{OccurredAt: now}); err == nil {
		t.Fatal("audit error must propagate")
	}
	if err := (&Service{}).recordAudit(context.Background(), auditdomain.AuditEvent{}); err != nil {
		t.Fatalf("nil audit writer: %v", err)
	}
	if actorType("") != "system" || actorType("user-1") != "user" {
		t.Fatal("actorType mapping wrong")
	}
}
