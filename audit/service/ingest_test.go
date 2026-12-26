// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Audit CQRS use case tests
// +----------------------------------------------------------------------
package service

import (
	"context"
	"errors"
	"testing"
	"time"

	auditdomain "github.com/darkerjoe/lioniam/audit/domain"
)

type fakeWriter struct {
	event auditdomain.AuditEvent
}

func (w *fakeWriter) Record(_ context.Context, event auditdomain.AuditEvent) error {
	w.event = event
	return nil
}

func TestIngestServiceDefaultsResult(t *testing.T) {
	writer := &fakeWriter{}
	service, err := NewIngestService(writer)
	if err != nil {
		t.Fatal(err)
	}
	occurred := time.Date(2026, 12, 27, 5, 0, 0, 0, time.UTC)
	err = service.Ingest(context.Background(), IngestAuditCommand{
		ID: "event-1", OccurredAt: &occurred, ActorType: "user", ActorID: "user-1",
		Action: "projection.rebuild", TargetType: "projection", TargetID: "task-view",
	})
	if err != nil {
		t.Fatal(err)
	}
	if writer.event.Result != "success" || writer.event.Action != "projection.rebuild" || !writer.event.OccurredAt.Equal(occurred) {
		t.Fatalf("event=%+v", writer.event)
	}
}

func TestIngestServiceRejectsInvalidInput(t *testing.T) {
	service, err := NewIngestService(&fakeWriter{})
	if err != nil {
		t.Fatal(err)
	}
	err = service.Ingest(context.Background(), IngestAuditCommand{ID: "event-2", ActorType: "user", Action: "projection.rebuild", Result: "unknown"})
	if !errors.Is(err, ErrInvalidAuditInput) {
		t.Fatalf("err=%v", err)
	}
}
