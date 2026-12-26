// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Lightweight tracer tests
// +----------------------------------------------------------------------
package observability

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
)

func TestLogTracerRecordsSpanResult(t *testing.T) {
	var output bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&output, &slog.HandlerOptions{Level: slog.LevelDebug}))
	tracer := NewLogTracer(logger)
	_, finish := tracer.Start(context.Background(), "command:audit.ingest")
	finish(errors.New("boom"))
	text := output.String()
	if !strings.Contains(text, "span=command:audit.ingest") || !strings.Contains(text, "result=error") || !strings.Contains(text, "error=boom") {
		t.Fatalf("trace output=%s", text)
	}
}

func TestLogTracerNilSafety(t *testing.T) {
	var tracer *LogTracer
	_, finish := tracer.Start(context.Background(), "query:audit.list")
	finish(nil)
}
