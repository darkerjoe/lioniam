// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Shadow admin component tests
// +----------------------------------------------------------------------
package shadowadmin

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/darkerjoe/liongo/ops/admin"
	"github.com/darkerjoe/lioniam/application/projection"
	shadowservice "github.com/darkerjoe/lioniam/application/shadow"
)

type fakeShadowRunner struct {
	options shadowservice.Options
	report  projection.ShadowReport
}

func (r *fakeShadowRunner) Run(_ context.Context, options shadowservice.Options) (projection.ShadowReport, error) {
	r.options = options
	return r.report, nil
}

func TestRegisterAndCompareAction(t *testing.T) {
	runner := &fakeShadowRunner{report: projection.ShadowReport{ShadowEvents: 2, CurrentEvents: 2}}
	service := &Service{runner: runner}
	registry := admin.NewRegistry()
	if err := Register(registry, service); err != nil {
		t.Fatal(err)
	}
	handler := registry.Handler(admin.HandlerOptions{})
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/admin/v1/capabilities", nil))
	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), `"component":"shadow"`) || !strings.Contains(recorder.Body.String(), `"name":"compare"`) {
		t.Fatalf("capabilities status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	request := httptest.NewRequest(http.MethodPost, "/admin/v1/components/shadow/history/actions/compare",
		strings.NewReader(`{"persist":true,"batch_size":25}`))
	recorder = httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusAccepted {
		t.Fatalf("action status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	var operation admin.Operation
	if err := json.Unmarshal(recorder.Body.Bytes(), &operation); err != nil {
		t.Fatal(err)
	}
	if operation.ID == "" {
		t.Fatal("missing operation id")
	}
	deadline := time.Now().Add(time.Second)
	for {
		recorder = httptest.NewRecorder()
		handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/admin/v1/operations/"+operation.ID, nil))
		if err := json.Unmarshal(recorder.Body.Bytes(), &operation); err != nil {
			t.Fatal(err)
		}
		if operation.State == admin.OperationSucceeded {
			break
		}
		if operation.State == admin.OperationFailed {
			t.Fatalf("operation failed: %+v", operation)
		}
		if time.Now().After(deadline) {
			t.Fatalf("operation did not finish: %+v", operation)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !runner.options.Persist || runner.options.BatchSize != 25 {
		t.Fatalf("options=%+v", runner.options)
	}
	if !strings.Contains(recorder.Body.String(), `"shadow_events":2`) {
		t.Fatalf("operation body=%s", recorder.Body.String())
	}
}

func TestCompareActionRejectsResetWithoutPersist(t *testing.T) {
	service := &Service{runner: &fakeShadowRunner{}}
	handler, err := NewHandler(service, admin.HandlerOptions{})
	if err != nil {
		t.Fatal(err)
	}
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/admin/v1/components/shadow/history/actions/compare",
		strings.NewReader(`{"reset_shadow":true}`))
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusAccepted {
		t.Fatalf("action status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	var operation admin.Operation
	if err := json.Unmarshal(recorder.Body.Bytes(), &operation); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Second)
	for {
		recorder = httptest.NewRecorder()
		handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/admin/v1/operations/"+operation.ID, nil))
		if err := json.Unmarshal(recorder.Body.Bytes(), &operation); err != nil {
			t.Fatal(err)
		}
		if operation.State == admin.OperationFailed {
			if !strings.Contains(operation.Error, "reset_shadow requires persist") {
				t.Fatalf("operation error=%q", operation.Error)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("operation did not fail: %+v", operation)
		}
		time.Sleep(5 * time.Millisecond)
	}
}
