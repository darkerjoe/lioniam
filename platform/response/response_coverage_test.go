// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Response envelope helper coverage tests
// +----------------------------------------------------------------------
package response

import (
	"errors"
	"net/http"
	"testing"

	"github.com/darkerjoe/liongo/core"
	platformdomain "github.com/darkerjoe/lioniam/platform/domain"
)

func responseStatus(t *testing.T, reply core.Reply) int {
	t.Helper()
	status, ok := reply.Attributes["api.status"].(int)
	if !ok {
		t.Fatalf("missing api.status: %+v", reply)
	}
	return status
}

func TestResponseEnvelopeHelpers(t *testing.T) {
	okReply := OK(map[string]any{"ok": true})
	if status := responseStatus(t, okReply); status != http.StatusOK {
		t.Fatalf("OK status = %d", status)
	}
	envelope, ok := okReply.Data.(core.Envelope)
	if !ok || envelope.Code != 0 || envelope.Message != "ok" {
		t.Fatalf("OK envelope = %+v", okReply.Data)
	}
	if status := responseStatus(t, WithStatus(http.StatusCreated, "created")); status != http.StatusCreated {
		t.Fatalf("WithStatus status = %d", status)
	}
	failReply := Fail(http.StatusBadRequest, 40001, "bad request")
	envelope, ok = failReply.Data.(core.Envelope)
	if !ok || envelope.Code != 40001 || envelope.Message != "bad request" || envelope.Data != nil {
		t.Fatalf("Fail envelope = %+v", failReply.Data)
	}
	if status := responseStatus(t, Raw(0, "raw")); status != http.StatusOK {
		t.Fatalf("Raw default status = %d", status)
	}
	if status := responseStatus(t, Raw(http.StatusAccepted, "raw")); status != http.StatusAccepted {
		t.Fatalf("Raw explicit status = %d", status)
	}
}

func TestDomainErrorPartsKindsAndOverrides(t *testing.T) {
	tests := []struct {
		kind       platformdomain.Kind
		wantStatus int
		wantCode   int
	}{
		{platformdomain.KindValidation, http.StatusBadRequest, 40000},
		{platformdomain.KindConflict, http.StatusConflict, 44003},
		{platformdomain.KindNotFound, http.StatusNotFound, 40400},
		{platformdomain.KindForbidden, http.StatusForbidden, 40300},
		{platformdomain.KindUnauthenticated, http.StatusUnauthorized, 40100},
		{platformdomain.KindInvalidState, http.StatusConflict, 45001},
		{platformdomain.KindRateLimited, http.StatusTooManyRequests, 42900},
		{platformdomain.KindInternal, http.StatusInternalServerError, 50000},
		{platformdomain.Kind("unknown"), http.StatusBadRequest, 40000},
	}
	for _, test := range tests {
		status, code, message, ok := DomainErrorParts(&platformdomain.Error{Kind: test.kind, Message: "message"})
		if !ok || status != test.wantStatus || code != test.wantCode || message != "message" {
			t.Fatalf("kind %q => %d %d %q %v", test.kind, status, code, message, ok)
		}
	}
	cause := errors.New("cause")
	status, code, message, ok := DomainErrorParts(&platformdomain.Error{
		Kind: platformdomain.KindConflict, HTTPStatus: http.StatusTeapot, BusinessCode: 49999, Cause: cause,
	})
	if !ok || status != http.StatusTeapot || code != 49999 || message != "cause" {
		t.Fatalf("override error = %d %d %q %v", status, code, message, ok)
	}
	if _, _, _, ok := DomainErrorParts(errors.New("plain")); ok {
		t.Fatal("plain error must not map")
	}
	if _, ok := FailDomain(errors.New("plain")); ok {
		t.Fatal("plain error must not produce a domain reply")
	}
	if reply, ok := FailDomain(&platformdomain.Error{Kind: platformdomain.KindNotFound, Message: "missing"}); !ok || responseStatus(t, reply) != http.StatusNotFound {
		t.Fatalf("FailDomain reply = %+v, %v", reply, ok)
	}
}
