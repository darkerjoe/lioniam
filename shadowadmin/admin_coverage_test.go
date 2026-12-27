// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Shadow admin options and registration error tests
// +----------------------------------------------------------------------
package shadowadmin

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/darkerjoe/liongo/ops/admin"
	"github.com/darkerjoe/lioniam/application/projection"
	shadowservice "github.com/darkerjoe/lioniam/application/shadow"
)

func TestShadowAdminOptionsParsingCoverage(t *testing.T) {
	options, err := optionsFromParams(nil)
	if err != nil || options.BatchSize != 100 || options.Persist || options.ResetShadow {
		t.Fatalf("default options = %+v, %v", options, err)
	}
	options, err = optionsFromParams(map[string]any{
		"persist": true, "reset_shadow": true, "batch_size": json.Number("25"),
	})
	if err != nil || !options.Persist || !options.ResetShadow || options.BatchSize != 25 {
		t.Fatalf("valid options = %+v, %v", options, err)
	}
	for _, value := range []any{int(1), int64(2), float64(3)} {
		options, err = optionsFromParams(map[string]any{"batch_size": value})
		if err != nil || options.BatchSize == 0 {
			t.Fatalf("batch_size %#v => %+v, %v", value, options, err)
		}
	}
	invalid := []map[string]any{
		{"persist": "yes"},
		{"reset_shadow": "yes"},
		{"batch_size": "10"},
		{"batch_size": 0},
		{"batch_size": 1001},
		{"batch_size": 1.5},
		{"batch_size": json.Number("bad")},
		{"reset_shadow": true},
	}
	for _, params := range invalid {
		if _, err := optionsFromParams(params); err == nil {
			t.Fatalf("invalid options %+v must fail", params)
		}
	}
	for _, value := range []any{int(1), int64(2), float64(3), json.Number("4")} {
		if parsed, ok := intValue(value); !ok || parsed == 0 {
			t.Fatalf("intValue(%#v) = %d, %v", value, parsed, ok)
		}
	}
	for _, value := range []any{"1", 1.5, json.Number("bad"), true, nil} {
		if _, ok := intValue(value); ok {
			t.Fatalf("intValue(%#v) must fail", value)
		}
	}
}

func TestShadowAdminRegistrationAndNilServiceCoverage(t *testing.T) {
	if err := Register(nil, &Service{}); err == nil {
		t.Fatal("nil registry must fail")
	}
	if err := Register(admin.NewRegistry(), nil); err == nil {
		t.Fatal("nil service must fail")
	}
	if _, err := NewHandler(nil, admin.HandlerOptions{}); err == nil {
		t.Fatal("nil service handler must fail")
	}
	service := NewService(nil)
	if service == nil || service.DB != nil || service.runner != nil {
		t.Fatalf("NewService(nil) = %+v", service)
	}
	if handler, err := NewHandler(service, admin.HandlerOptions{}); err != nil || handler == nil {
		t.Fatalf("NewHandler(nil DB) = %v, %v", handler, err)
	}
	runnerErr := errors.New("runner failed")
	service = &Service{runner: &errorShadowRunner{err: runnerErr}}
	handler, err := NewHandler(service, admin.HandlerOptions{})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodPost,
		"/admin/v1/components/shadow/history/actions/compare", strings.NewReader(`{}`)))
	if recorder.Code != http.StatusAccepted {
		t.Fatalf("action status = %d, body=%s", recorder.Code, recorder.Body.String())
	}
	var operation admin.Operation
	if err := json.Unmarshal(recorder.Body.Bytes(), &operation); err != nil {
		t.Fatalf("decode operation: %v", err)
	}
	deadline := time.Now().Add(time.Second)
	for {
		recorder = httptest.NewRecorder()
		handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/admin/v1/operations/"+operation.ID, nil))
		if err := json.Unmarshal(recorder.Body.Bytes(), &operation); err != nil {
			t.Fatalf("decode operation poll: %v", err)
		}
		if operation.State == admin.OperationFailed {
			if !strings.Contains(operation.Error, "runner failed") {
				t.Fatalf("operation error = %q", operation.Error)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("operation did not fail: %+v", operation)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

type errorShadowRunner struct {
	err error
}

func (r *errorShadowRunner) Run(_ context.Context, _ shadowservice.Options) (projection.ShadowReport, error) {
	return projection.ShadowReport{}, r.err
}
