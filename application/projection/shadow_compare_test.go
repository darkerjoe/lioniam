// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Shadow history comparison tests
// +----------------------------------------------------------------------
package projection_test

import (
	"context"
	"testing"
	"time"

	"github.com/darkerjoe/lioniam/application/domain"
	"github.com/darkerjoe/lioniam/application/projection"
)

type fakeCurrentHistory struct {
	records []domain.EventHistoryRecord
	calls   int
}

func (f *fakeCurrentHistory) ListAll(_ context.Context, limit, offset int) ([]domain.EventHistoryRecord, int64, error) {
	f.calls++
	if offset >= len(f.records) {
		return nil, int64(len(f.records)), nil
	}
	end := offset + limit
	if end > len(f.records) {
		end = len(f.records)
	}
	return f.records[offset:end], int64(len(f.records)), nil
}

func TestCompareShadowHistoryReportsDiff(t *testing.T) {
	now := time.Date(2026, 12, 27, 9, 0, 0, 0, time.UTC)
	current := &fakeCurrentHistory{records: []domain.EventHistoryRecord{
		{EventID: "same", AggregateType: "application", AggregateID: "app-1", EventType: "created", Payload: []byte(`{"name":"demo"}`), OccurredAt: now},
		{EventID: "changed", AggregateType: "application", AggregateID: "app-1", EventType: "created", Payload: []byte(`{"name":"old"}`), OccurredAt: now},
		{EventID: "extra", AggregateType: "user", AggregateID: "user-1", EventType: "created", Payload: []byte(`{}`), OccurredAt: now},
	}}
	shadow := []domain.EventHistoryRecord{
		{EventID: "same", AggregateType: "application", AggregateID: "app-1", EventType: "created", Payload: []byte(`{"name":"demo"}`), OccurredAt: now},
		{EventID: "changed", AggregateType: "application", AggregateID: "app-1", EventType: "created", Payload: []byte(`{"name":"new"}`), OccurredAt: now},
		{EventID: "missing", AggregateType: "tenant", AggregateID: "tenant-1", EventType: "created", Payload: []byte(`{}`), OccurredAt: now},
	}
	report, err := projection.CompareShadowHistory(context.Background(), current, shadow, 2)
	if err != nil {
		t.Fatal(err)
	}
	if !report.HasDiff() || len(report.Missing) != 1 || len(report.Extra) != 1 || len(report.Changed) != 1 {
		t.Fatalf("report=%+v", report)
	}
	if report.Missing[0] != "missing" || report.Extra[0] != "extra" || report.Changed[0].EventID != "changed" {
		t.Fatalf("report=%+v", report)
	}
	if len(report.Changed[0].Fields) != 1 || report.Changed[0].Fields[0] != "payload" {
		t.Fatalf("changed=%+v", report.Changed[0])
	}
}
