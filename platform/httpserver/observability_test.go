// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: HTTP access and failure metrics tests
// +----------------------------------------------------------------------
package httpserver

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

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

func TestInstrumentRecordsHTTPFailure(t *testing.T) {
	metrics := &testMetrics{}
	handler := Instrument(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusServiceUnavailable)
	}), InstrumentOptions{Metrics: metrics, Service: "ops-admin"})
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/admin/v1/capabilities", nil))
	if recorder.Code != http.StatusServiceUnavailable {
		t.Fatalf("status=%d", recorder.Code)
	}
	if metrics.counters["lioniam_http_requests_total"] != 1 || metrics.counters["lioniam_http_request_failures_total"] != 1 {
		t.Fatalf("metrics=%+v", metrics.counters)
	}
}
