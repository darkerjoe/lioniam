// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Admin auditor metrics tests
// +----------------------------------------------------------------------
package observability

import (
	"context"
	"testing"

	"github.com/darkerjoe/liongo/ops/admin"
)

type recordingAuditor struct {
	events []admin.AuditEvent
}

func (a *recordingAuditor) Record(_ context.Context, event admin.AuditEvent) error {
	a.events = append(a.events, event)
	return nil
}

type testAdminMetrics struct {
	counters map[string]int64
}

func (m *testAdminMetrics) Counter(name string, delta int64, _ map[string]string) {
	if m.counters == nil {
		m.counters = make(map[string]int64)
	}
	m.counters[name] += delta
}
func (m *testAdminMetrics) Histogram(string, float64, map[string]string) {}
func (m *testAdminMetrics) Gauge(string, float64, map[string]string)     {}

func TestAdminAuditorRecordsFailures(t *testing.T) {
	next := &recordingAuditor{}
	metrics := &testAdminMetrics{}
	auditor := &AdminAuditor{Next: next, Metrics: metrics}
	event := admin.AuditEvent{Component: "shadow", Action: "compare", Result: "failure", Success: false}
	if err := auditor.Record(context.Background(), event); err != nil {
		t.Fatal(err)
	}
	if len(next.events) != 1 || next.events[0].Action != "compare" {
		t.Fatalf("events=%+v", next.events)
	}
	if metrics.counters["lioniam_ops_admin_audit_events_total"] != 1 || metrics.counters["lioniam_ops_admin_action_failures_total"] != 1 {
		t.Fatalf("metrics=%+v", metrics.counters)
	}
}
