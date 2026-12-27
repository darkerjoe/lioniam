// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Audit service validation and worker coverage tests
// +----------------------------------------------------------------------
package service

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/darkerjoe/liongo/ddd/application/dto"
	"github.com/darkerjoe/liongo/ddd/infrastructure/dao"
	auditdomain "github.com/darkerjoe/lioniam/audit/domain"
)

type auditCoverageWriter struct {
	err   error
	event auditdomain.AuditEvent
}

func (w *auditCoverageWriter) Record(_ context.Context, event auditdomain.AuditEvent) error {
	if w.err != nil {
		return w.err
	}
	w.event = event
	return nil
}

type auditCoverageReader struct {
	query dao.Query
	err   error
}

func (r *auditCoverageReader) Find(context.Context, string) (AuditEventDTO, error) {
	return AuditEventDTO{}, dao.ErrNotFound
}

func (r *auditCoverageReader) List(_ context.Context, query dao.Query) (dto.PageResult[AuditEventDTO], error) {
	r.query = query
	if r.err != nil {
		return dto.PageResult[AuditEventDTO]{}, r.err
	}
	return dto.PageResult[AuditEventDTO]{
		Items: []AuditEventDTO{{ID: "event-1"}}, Total: 3, Page: query.Page.Page, PageSize: query.Page.PageSize,
	}, nil
}

type auditCoverageOutbox struct {
	events         []auditdomain.OutboxEvent
	claimErr       error
	cleanupErr     error
	cleanupDeleted int64
	published      []string
	failed         []string
	cleanupBefore  time.Time
}

func (o *auditCoverageOutbox) ClaimPending(context.Context, string, int, time.Duration) ([]auditdomain.OutboxEvent, error) {
	return o.events, o.claimErr
}

func (o *auditCoverageOutbox) FetchPending(context.Context, int) ([]auditdomain.OutboxEvent, error) {
	return o.events, nil
}

func (o *auditCoverageOutbox) MarkPublished(_ context.Context, id, _ string) error {
	if id == "publish-fail" {
		return errors.New("publish failed")
	}
	o.published = append(o.published, id)
	return nil
}

func (o *auditCoverageOutbox) MarkFailed(_ context.Context, id, _ string, _ error) error {
	o.failed = append(o.failed, id)
	return nil
}

func (o *auditCoverageOutbox) CleanupPublished(_ context.Context, before time.Time) (int64, error) {
	o.cleanupBefore = before
	return o.cleanupDeleted, o.cleanupErr
}

func TestIngestServiceCoverage(t *testing.T) {
	if _, err := NewIngestService(nil); err == nil {
		t.Fatal("nil writer must fail")
	}
	var nilIngest *IngestService
	if err := nilIngest.Ingest(context.Background(), IngestAuditCommand{}); err == nil {
		t.Fatal("nil ingest service must fail")
	}
	if err := (&IngestService{}).Ingest(context.Background(), IngestAuditCommand{}); err == nil {
		t.Fatal("ingest without writer must fail")
	}
	base := IngestAuditCommand{ID: "event-1", ActorType: "user", Action: "audit.coverage"}
	tests := []struct {
		name   string
		mutate func(*IngestAuditCommand)
	}{
		{"missing action", func(c *IngestAuditCommand) { c.Action = "" }},
		{"missing actor type", func(c *IngestAuditCommand) { c.ActorType = "" }},
		{"invalid result", func(c *IngestAuditCommand) { c.Result = "unknown" }},
		{"invalid metadata", func(c *IngestAuditCommand) { c.Metadata = []byte(`{`) }},
		{"invalid tenant", func(c *IngestAuditCommand) { c.TenantID = "not-a-uuid" }},
		{"invalid app", func(c *IngestAuditCommand) { c.AppID = "not-a-uuid" }},
		{"invalid actor ip", func(c *IngestAuditCommand) { c.ActorIP = "not-an-ip" }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			service, err := NewIngestService(&auditCoverageWriter{})
			if err != nil {
				t.Fatalf("NewIngestService: %v", err)
			}
			command := base
			test.mutate(&command)
			if err := service.Ingest(context.Background(), command); !errors.Is(err, ErrInvalidAuditInput) {
				t.Fatalf("error = %v, want ErrInvalidAuditInput", err)
			}
		})
	}

	now := time.Date(2026, 12, 28, 5, 0, 0, 0, time.FixedZone("UTC+8", 8*3600))
	writer := &auditCoverageWriter{}
	service, err := NewIngestService(writer)
	if err != nil {
		t.Fatalf("NewIngestService: %v", err)
	}
	service.Now = func() time.Time { return now }
	occurred := now.Add(time.Hour)
	command := base
	command.OccurredAt = &occurred
	if err := service.Ingest(context.Background(), command); err != nil {
		t.Fatalf("Ingest: %v", err)
	}
	if writer.event.ID == "" || writer.event.Result != "success" || !writer.event.OccurredAt.Equal(occurred.UTC()) || string(writer.event.Metadata) != "{}" {
		t.Fatalf("ingested event = %+v", writer.event)
	}
	// A command without an explicit id or timestamp gets generated defaults.
	service.Now = func() time.Time { return now }
	if err := service.Ingest(context.Background(), IngestAuditCommand{ActorType: "system", Action: "audit.default"}); err != nil {
		t.Fatalf("default ingest: %v", err)
	}
	if writer.event.ID == "" || !writer.event.OccurredAt.Equal(now.UTC()) {
		t.Fatalf("default event = %+v", writer.event)
	}
	failing, err := NewIngestService(&auditCoverageWriter{err: errors.New("write failed")})
	if err != nil {
		t.Fatalf("NewIngestService failing: %v", err)
	}
	if err := failing.Ingest(context.Background(), base); err == nil {
		t.Fatal("writer failure must be returned")
	}
}

func TestQueryServiceCoverage(t *testing.T) {
	if _, err := NewQueryService(nil); err == nil {
		t.Fatal("nil reader must fail")
	}
	reader := &auditCoverageReader{}
	service, err := NewQueryService(reader)
	if err != nil {
		t.Fatalf("NewQueryService: %v", err)
	}
	from := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	to := from.Add(time.Hour)
	result, err := service.List(context.Background(), auditdomain.AuditFilter{
		TenantID: "tenant-1", ActorType: "user", ActorID: "user-1", Action: "audit.coverage",
		From: &from, To: &to, Limit: 200, Offset: 150,
	})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if reader.query.Page.Page != 2 || reader.query.Page.PageSize != 100 || result.Total != 3 {
		t.Fatalf("query page=%+v result=%+v", reader.query.Page, result)
	}
	for _, key := range []string{"tenant_id", "actor_type", "actor_id", "action", "from", "to"} {
		if _, ok := reader.query.Filters[key]; !ok {
			t.Fatalf("filter %q is missing: %+v", key, reader.query.Filters)
		}
	}
	if _, err := service.List(context.Background(), auditdomain.AuditFilter{Limit: 0, Offset: -10}); err != nil {
		t.Fatalf("List defaults: %v", err)
	}
	if reader.query.Page.Page != 1 || reader.query.Page.PageSize != 20 || len(reader.query.Filters) != 0 {
		t.Fatalf("default query page=%+v filters=%+v", reader.query.Page, reader.query.Filters)
	}
	reader.err = errors.New("query failed")
	if _, err := service.List(context.Background(), auditdomain.AuditFilter{}); err == nil {
		t.Fatal("reader failure must be returned")
	}
}

func TestAuditWorkerCoverage(t *testing.T) {
	var nilWorker *Worker
	if err := nilWorker.Run(context.Background()); err != nil {
		t.Fatalf("nil worker run: %v", err)
	}
	if err := (&Worker{}).Run(context.Background()); err != nil {
		t.Fatalf("worker without repository run: %v", err)
	}
	if handled := nilWorker.ProcessOnce(context.Background()); handled != 0 {
		t.Fatalf("nil worker processed = %d", handled)
	}
	if deleted, err := nilWorker.CleanupOnce(context.Background()); err != nil || deleted != 0 {
		t.Fatalf("nil worker cleanup = %d, %v", deleted, err)
	}
	if deleted, err := (&Worker{}).CleanupOnce(context.Background()); err != nil || deleted != 0 {
		t.Fatalf("worker without repository cleanup = %d, %v", deleted, err)
	}

	ctx := context.Background()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	repo := &auditCoverageOutbox{}
	worker := &Worker{Repository: repo, Logger: logger, WorkerID: "coverage-worker", Handler: func(context.Context, auditdomain.OutboxEvent) error { return nil }}
	if handled := worker.ProcessOnce(ctx); handled != 0 {
		t.Fatalf("empty claim handled = %d", handled)
	}
	repo.claimErr = errors.New("claim failed")
	if handled := worker.ProcessOnce(ctx); handled != 0 {
		t.Fatalf("claim failure handled = %d", handled)
	}
	repo.claimErr = nil
	repo.events = []auditdomain.OutboxEvent{{ID: "ok"}, {ID: "publish-fail"}}
	if handled := worker.ProcessOnce(ctx); handled != 1 {
		t.Fatalf("processed = %d, want 1", handled)
	}
	repo.events = []auditdomain.OutboxEvent{{ID: "fail"}}
	worker.Handler = func(_ context.Context, event auditdomain.OutboxEvent) error {
		if event.ID == "fail" {
			return errors.New("handler failed")
		}
		return nil
	}
	if handled := worker.ProcessOnce(ctx); handled != 0 {
		t.Fatalf("failed handler processed = %d", handled)
	}
	if len(repo.failed) == 0 || repo.failed[0] != "fail" {
		t.Fatalf("failed events = %+v", repo.failed)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	repo.events = []auditdomain.OutboxEvent{{ID: "cancelled"}}
	if handled := worker.ProcessOnce(cancelled); handled != 0 {
		t.Fatal("cancelled worker must not process events")
	}

	repo.cleanupDeleted = 2
	repo.cleanupErr = nil
	historyCalled := false
	worker.HistoryCleanup = func(context.Context, time.Time) (int64, error) {
		historyCalled = true
		return 3, nil
	}
	if deleted, err := worker.CleanupOnce(ctx); err != nil || deleted != 5 {
		t.Fatalf("cleanup = %d, %v", deleted, err)
	}
	if !historyCalled || repo.cleanupBefore.IsZero() {
		t.Fatal("cleanup did not invoke history cleanup or pass cutoff")
	}
	repo.cleanupErr = errors.New("cleanup failed")
	if _, err := worker.CleanupOnce(ctx); err == nil {
		t.Fatal("cleanup failure must be returned")
	}
	repo.cleanupErr = nil
	worker.HistoryCleanup = func(context.Context, time.Time) (int64, error) { return 0, errors.New("history failed") }
	if _, err := worker.CleanupOnce(ctx); err == nil {
		t.Fatal("history cleanup failure must be returned")
	}

	repo.cleanupErr = nil
	worker.HistoryCleanup = nil
	worker.WorkerID = ""
	worker.Interval = time.Millisecond
	repo.events = nil
	runCtx, cancelRun := context.WithCancel(ctx)
	cancelRun()
	if err := worker.Run(runCtx); err != nil {
		t.Fatalf("cancelled worker run: %v", err)
	}
}
