// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: HTTP access log and failure metrics middleware
// +----------------------------------------------------------------------
package httpserver

import (
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/darkerjoe/liongo/core"
)

// InstrumentOptions configures the HTTP access/failure middleware.
type InstrumentOptions struct {
	Logger  *slog.Logger
	Metrics core.Metrics
	Service string
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (w *statusRecorder) WriteHeader(status int) {
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

func (w *statusRecorder) Write(body []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(body)
}

// Instrument records one access log and request/failure metrics per request.
// It uses r.Pattern when available to avoid high-cardinality route labels.
func Instrument(next http.Handler, options InstrumentOptions) http.Handler {
	if next == nil {
		next = http.NotFoundHandler()
	}
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		started := time.Now()
		recorder := &statusRecorder{ResponseWriter: rw}
		next.ServeHTTP(recorder, r)
		status := recorder.status
		if status == 0 {
			status = http.StatusOK
		}
		route := r.Pattern
		if route == "" {
			route = r.URL.Path
		}
		tags := map[string]string{
			"service": options.Service, "method": r.Method, "route": route,
			"status": strconv.Itoa(status),
		}
		if options.Metrics != nil {
			options.Metrics.Counter("lioniam_http_requests_total", 1, tags)
			options.Metrics.Histogram("lioniam_http_request_duration_seconds", time.Since(started).Seconds(), tags)
			if status >= http.StatusBadRequest {
				options.Metrics.Counter("lioniam_http_request_failures_total", 1, tags)
			}
		}
		if options.Logger != nil {
			options.Logger.Info("http request",
				"service", options.Service, "method", r.Method, "path", r.URL.Path,
				"route", route, "status", status, "duration_ms", time.Since(started).Milliseconds())
		}
	})
}
