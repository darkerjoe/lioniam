// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Lightweight log tracer bridging Liongo core.Tracer
// +----------------------------------------------------------------------
package observability

import (
	"context"
	"log/slog"
	"time"

	"github.com/darkerjoe/liongo/core"
)

// LogTracer records span boundaries as structured logs. Production deployments
// can replace it with an OpenTelemetry starter without changing call sites.
type LogTracer struct {
	Logger *slog.Logger
}

// NewLogTracer creates a log-backed tracer.
func NewLogTracer(logger *slog.Logger) *LogTracer {
	return &LogTracer{Logger: logger}
}

var _ core.Tracer = (*LogTracer)(nil)

// Start starts a span and returns a finish callback carrying result and error.
func (t *LogTracer) Start(ctx context.Context, name string) (context.Context, func(error)) {
	started := time.Now()
	if t != nil && t.Logger != nil {
		t.Logger.Debug("trace span start", "span", name)
	}
	return ctx, func(err error) {
		if t == nil || t.Logger == nil {
			return
		}
		result := "ok"
		if err != nil {
			result = "error"
		}
		t.Logger.Debug("trace span end", "span", name, "result", result, "duration", time.Since(started).String())
		if err != nil {
			t.Logger.Warn("trace span error", "span", name, "error", err)
		}
	}
}
