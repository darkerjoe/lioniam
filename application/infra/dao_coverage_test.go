// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Application read-side DAO adapter coverage tests
// +----------------------------------------------------------------------
package infra

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/darkerjoe/liongo/ddd/application/dto"
	"github.com/darkerjoe/liongo/ddd/infrastructure/dao"
	applicationdomain "github.com/darkerjoe/lioniam/application/domain"
)

type applicationCoverageReader struct {
	app      applicationdomain.Application
	findErr  error
	listErr  error
	countErr error
	status   applicationdomain.Status
	limit    int
	offset   int
	count    int64
}

func (r *applicationCoverageReader) FindByID(_ context.Context, id string) (applicationdomain.Application, error) {
	if r.findErr != nil {
		return applicationdomain.Application{}, r.findErr
	}
	if id != r.app.AppID() {
		return applicationdomain.Application{}, applicationdomain.ErrNotFound
	}
	return r.app, nil
}

func (r *applicationCoverageReader) List(_ context.Context, status applicationdomain.Status, limit, offset int) ([]applicationdomain.Application, error) {
	r.status, r.limit, r.offset = status, limit, offset
	if r.listErr != nil {
		return nil, r.listErr
	}
	return []applicationdomain.Application{r.app}, nil
}

func (r *applicationCoverageReader) Count(_ context.Context, status applicationdomain.Status) (int64, error) {
	r.status = status
	if r.countErr != nil {
		return 0, r.countErr
	}
	return r.count, nil
}

type applicationEventCoverageReader struct {
	event         applicationdomain.EventHistoryRecord
	findErr       error
	listErr       error
	aggregateType string
	aggregateID   string
	eventType     string
	limit         int
	offset        int
}

func (r *applicationEventCoverageReader) FindByID(_ context.Context, id string) (applicationdomain.EventHistoryRecord, error) {
	if r.findErr != nil {
		return applicationdomain.EventHistoryRecord{}, r.findErr
	}
	if id != r.event.EventID {
		return applicationdomain.EventHistoryRecord{}, applicationdomain.ErrNotFound
	}
	return r.event, nil
}

func (r *applicationEventCoverageReader) List(_ context.Context, aggregateType, aggregateID, eventType string, limit, offset int) ([]applicationdomain.EventHistoryRecord, int64, error) {
	r.aggregateType, r.aggregateID, r.eventType, r.limit, r.offset = aggregateType, aggregateID, eventType, limit, offset
	if r.listErr != nil {
		return nil, 0, r.listErr
	}
	return []applicationdomain.EventHistoryRecord{r.event}, 1, nil
}

type applicationRequestCoverageReader struct {
	request  applicationdomain.ApplicationRequest
	findErr  error
	listErr  error
	countErr error
	status   applicationdomain.RequestStatus
	limit    int
	offset   int
	count    int64
}

func (r *applicationRequestCoverageReader) FindByID(_ context.Context, id string) (applicationdomain.ApplicationRequest, error) {
	if r.findErr != nil {
		return applicationdomain.ApplicationRequest{}, r.findErr
	}
	if id != r.request.ID() {
		return applicationdomain.ApplicationRequest{}, applicationdomain.ErrRequestNotFound
	}
	return r.request, nil
}

func (r *applicationRequestCoverageReader) List(_ context.Context, status applicationdomain.RequestStatus, limit, offset int) ([]applicationdomain.ApplicationRequest, error) {
	r.status, r.limit, r.offset = status, limit, offset
	if r.listErr != nil {
		return nil, r.listErr
	}
	return []applicationdomain.ApplicationRequest{r.request}, nil
}

func (r *applicationRequestCoverageReader) Count(_ context.Context, status applicationdomain.RequestStatus) (int64, error) {
	r.status = status
	if r.countErr != nil {
		return 0, r.countErr
	}
	return r.count, nil
}

func applicationDAOCoverageFixture(t *testing.T, aggregateType string) (applicationdomain.Application, applicationdomain.ApplicationRequest, applicationdomain.EventHistoryRecord) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	app, err := applicationdomain.NewApplication(applicationdomain.NewApplicationParams{
		AppID: "019b0000-0000-7000-8000-000000008001", Slug: "dao-coverage", Name: "DAO Coverage",
		Status: applicationdomain.StatusActive, ClientType: applicationdomain.ClientConfidential,
		TokenEndpointAuthMethod: applicationdomain.AuthMethodBasic, AllowedGrantTypes: []string{"authorization_code"},
		RedirectURIs: []string{"https://dao.example.com/callback"}, AllowedScopes: []string{"openid"},
		CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("new application: %v", err)
	}
	request, err := applicationdomain.NewApplicationRequest(applicationdomain.NewApplicationRequestParams{
		ID: "019b0000-0000-7000-8000-000000008002", ApplicantUserID: "019b0000-0000-7000-8000-000000008003",
		Name: "DAO Request", Slug: "dao-request", RedirectURIs: []string{"https://dao.example.com/callback"},
		AllowedGrantTypes: []string{"authorization_code"}, AllowedScopes: []string{"openid"},
		Status: applicationdomain.RequestPendingReview, CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("new application request: %v", err)
	}
	event := applicationdomain.EventHistoryRecord{
		EventID: "019b0000-0000-7000-8000-000000008004", AggregateType: aggregateType,
		AggregateID: app.AppID(), EventType: "ApplicationCreated", Payload: []byte(`{"ok":true}`), OccurredAt: now,
	}
	return app, request, event
}

func TestApplicationDAOAdapterCoverage(t *testing.T) {
	ctx := context.Background()
	app, _, _ := applicationDAOCoverageFixture(t, "application")
	reader := &applicationCoverageReader{app: app, count: 1}
	adapter := NewApplicationDAO(reader)
	if got, err := adapter.Find(ctx, app.AppID()); err != nil || got.AppID != app.AppID() || got.Slug != app.Slug() {
		t.Fatalf("Find = %+v, %v", got, err)
	}
	if _, err := adapter.Find(ctx, "not-found"); !errors.Is(err, dao.ErrNotFound) {
		t.Fatalf("missing Find err = %v", err)
	}
	reader.findErr = errors.New("repository failed")
	if _, err := adapter.Find(ctx, app.AppID()); err == nil {
		t.Fatal("Find repository error must propagate")
	}
	reader.findErr = nil
	result, err := adapter.List(ctx, dao.Query{
		Filters: map[string]any{"status": "active"}, Page: dto.PageRequest{Page: 2, PageSize: 5},
	})
	if err != nil || result.Total != 1 || len(result.Items) != 1 || result.Page != 2 || result.PageSize != 5 {
		t.Fatalf("List = %+v, %v", result, err)
	}
	if reader.status != applicationdomain.StatusActive || reader.limit != 5 || reader.offset != 5 {
		t.Fatalf("List reader args status=%q limit=%d offset=%d", reader.status, reader.limit, reader.offset)
	}
	reader.listErr = errors.New("list failed")
	if _, err := adapter.List(ctx, dao.Query{}); err == nil {
		t.Fatal("List repository error must propagate")
	}
	reader.listErr = nil
	reader.countErr = errors.New("count failed")
	if _, err := adapter.List(ctx, dao.Query{}); err == nil {
		t.Fatal("Count repository error must propagate")
	}
	if _, err := (&ApplicationDAO{}).Find(ctx, app.AppID()); err == nil {
		t.Fatal("DAO without reader must fail Find")
	}
	if _, err := (&ApplicationDAO{}).List(ctx, dao.Query{}); err == nil {
		t.Fatal("DAO without reader must fail List")
	}
}

func TestApplicationEventDAOAdapterCoverage(t *testing.T) {
	ctx := context.Background()
	_, _, event := applicationDAOCoverageFixture(t, "application")
	reader := &applicationEventCoverageReader{event: event}
	adapter := NewApplicationEventDAO(reader)
	got, err := adapter.Find(ctx, event.EventID)
	if err != nil || got.EventID != event.EventID || got.AppID != event.AggregateID {
		t.Fatalf("Find = %+v, %v", got, err)
	}
	if _, err := adapter.Find(ctx, "not-found"); !errors.Is(err, dao.ErrNotFound) {
		t.Fatalf("missing Find err = %v", err)
	}
	reader.findErr = errors.New("event repository failed")
	if _, err := adapter.Find(ctx, event.EventID); err == nil {
		t.Fatal("event repository error must propagate")
	}
	reader.findErr = nil
	result, err := adapter.List(ctx, dao.Query{
		Filters: map[string]any{"aggregate_type": "application", "aggregate_id": event.AggregateID, "event_type": "ApplicationCreated"},
		Page:    dto.PageRequest{Page: 3, PageSize: 10},
	})
	if err != nil || result.Total != 1 || len(result.Items) != 1 || result.Items[0].AppID != event.AggregateID {
		t.Fatalf("List = %+v, %v", result, err)
	}
	if reader.aggregateType != "application" || reader.aggregateID != event.AggregateID || reader.eventType != "ApplicationCreated" || reader.limit != 10 || reader.offset != 20 {
		t.Fatalf("List reader args = %+v", reader)
	}
	reader.listErr = errors.New("event list failed")
	if _, err := adapter.List(ctx, dao.Query{}); err == nil {
		t.Fatal("event list error must propagate")
	}
	if _, err := (&ApplicationEventDAO{}).Find(ctx, event.EventID); err == nil {
		t.Fatal("event DAO without reader must fail Find")
	}
	if _, err := (&ApplicationEventDAO{}).List(ctx, dao.Query{}); err == nil {
		t.Fatal("event DAO without reader must fail List")
	}
	nonApplication := applicationEventDTO(applicationdomain.EventHistoryRecord{EventID: event.EventID, AggregateType: "user", AggregateID: event.AggregateID})
	if nonApplication.AppID != "" {
		t.Fatalf("non-application event AppID = %q", nonApplication.AppID)
	}
}

func TestApplicationRequestDAOAdapterCoverage(t *testing.T) {
	ctx := context.Background()
	_, request, _ := applicationDAOCoverageFixture(t, "application")
	reader := &applicationRequestCoverageReader{request: request, count: 1}
	adapter := NewApplicationRequestDAO(reader)
	if got, err := adapter.Find(ctx, request.ID()); err != nil || got.ID != request.ID() {
		t.Fatalf("Find = %+v, %v", got, err)
	}
	if _, err := adapter.Find(ctx, "not-found"); !errors.Is(err, dao.ErrNotFound) {
		t.Fatalf("missing Find err = %v", err)
	}
	reader.findErr = errors.New("request repository failed")
	if _, err := adapter.Find(ctx, request.ID()); err == nil {
		t.Fatal("request repository error must propagate")
	}
	reader.findErr = nil
	result, err := adapter.List(ctx, dao.Query{
		Filters: map[string]any{"status": "pending_review"}, Page: dto.PageRequest{Page: 2, PageSize: 5},
	})
	if err != nil || result.Total != 1 || len(result.Items) != 1 || result.Page != 2 {
		t.Fatalf("List = %+v, %v", result, err)
	}
	if reader.status != applicationdomain.RequestPendingReview || reader.limit != 5 || reader.offset != 5 {
		t.Fatalf("List reader args status=%q limit=%d offset=%d", reader.status, reader.limit, reader.offset)
	}
	reader.listErr = errors.New("request list failed")
	if _, err := adapter.List(ctx, dao.Query{}); err == nil {
		t.Fatal("request list error must propagate")
	}
	reader.listErr = nil
	reader.countErr = errors.New("request count failed")
	if _, err := adapter.List(ctx, dao.Query{}); err == nil {
		t.Fatal("request count error must propagate")
	}
	if _, err := (&ApplicationRequestDAO{}).Find(ctx, request.ID()); err == nil {
		t.Fatal("request DAO without reader must fail Find")
	}
	if _, err := (&ApplicationRequestDAO{}).List(ctx, dao.Query{}); err == nil {
		t.Fatal("request DAO without reader must fail List")
	}
}
