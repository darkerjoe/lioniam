// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Shadow service metrics tests
// +----------------------------------------------------------------------
package shadow

import (
	"context"
	"testing"
	"time"

	applicationdomain "github.com/darkerjoe/lioniam/application/domain"
	auditdomain "github.com/darkerjoe/lioniam/audit/domain"
	auditinfra "github.com/darkerjoe/lioniam/audit/infra"
)

type fakeCurrent struct{}

func (fakeCurrent) ListAll(context.Context, int, int) ([]applicationdomain.EventHistoryRecord, int64, error) {
	return nil, 0, nil
}

type testMetrics struct {
	counters map[string]int64
	gauges   map[string]float64
}

func (m *testMetrics) Counter(name string, delta int64, _ map[string]string) {
	if m.counters == nil {
		m.counters = make(map[string]int64)
	}
	m.counters[name] += delta
}
func (m *testMetrics) Histogram(string, float64, map[string]string) {}
func (m *testMetrics) Gauge(name string, value float64, _ map[string]string) {
	if m.gauges == nil {
		m.gauges = make(map[string]float64)
	}
	m.gauges[name] = value
}

func TestRunRecordsShadowDiffMetrics(t *testing.T) {
	now := time.Date(2026, 12, 27, 9, 0, 0, 0, time.UTC)
	outbox, err := auditinfra.NewOutboxEventStoreFromEvents([]auditdomain.OutboxEvent{
		{ID: "event-1", Sequence: 1, EventType: "application.created", AggregateType: "application", AggregateID: "app-1", Payload: []byte(`{}`), AvailableAt: now, CreatedAt: now},
	})
	if err != nil {
		t.Fatal(err)
	}
	metrics := &testMetrics{}
	service := NewService(outbox, fakeCurrent{}, nil, nil, metrics)
	report, err := service.Run(context.Background(), Options{BatchSize: 10})
	if err != nil {
		t.Fatal(err)
	}
	if !report.HasDiff() {
		t.Fatalf("report=%+v", report)
	}
	if metrics.counters["lioniam_shadow_compare_runs_total"] != 1 || metrics.counters["lioniam_shadow_compare_differences_total"] != 1 {
		t.Fatalf("counters=%+v", metrics.counters)
	}
	if metrics.gauges["lioniam_shadow_missing_events"] != 1 {
		t.Fatalf("gauges=%+v", metrics.gauges)
	}
}
