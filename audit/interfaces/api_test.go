// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Audit ingestion API tests
// +----------------------------------------------------------------------
package interfaces

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/darkerjoe/liongo/core"
	auditdomain "github.com/darkerjoe/lioniam/audit/domain"
	oauthservice "github.com/darkerjoe/lioniam/oauth/service"
)

type testTokenVerifier struct {
	token oauthservice.AccessToken
}

func (v testTokenVerifier) VerifyAccessToken(context.Context, string) (oauthservice.AccessToken, error) {
	return v.token, nil
}

type testAuditWriter struct {
	event auditdomain.AuditEvent
}

func (w *testAuditWriter) Record(_ context.Context, event auditdomain.AuditEvent) error {
	w.event = event
	return nil
}

func TestIngestAuditEvent(t *testing.T) {
	writer := &testAuditWriter{}
	api := &API{
		Tokens: testTokenVerifier{token: oauthservice.AccessToken{SubjectType: "client", Scope: "iam.audit.write"}},
		Writer: writer,
	}
	body := `{"actor_type":"user","actor_id":"user-1","action":"projection.rebuild","target_type":"projection","target_id":"task-view","result":"success","metadata":{"projection":"task-view"}}`
	request := httptest.NewRequest(http.MethodPost, "/v1/internal/audit-events", strings.NewReader(body))
	request.Header.Set("Authorization", "Bearer service-token")
	reply, err := api.IngestAuditEvent(context.Background(), core.Invocation{Attributes: map[string]any{"api.request": request}})
	if err != nil {
		t.Fatal(err)
	}
	if reply.Attributes["api.status"] != http.StatusOK {
		t.Fatalf("reply=%+v", reply)
	}
	if writer.event.Action != "projection.rebuild" || writer.event.TargetID != "task-view" || writer.event.ActorID != "user-1" {
		t.Fatalf("event=%+v", writer.event)
	}
}

func TestIngestAuditEventRequiresServiceScope(t *testing.T) {
	api := &API{
		Tokens: testTokenVerifier{token: oauthservice.AccessToken{SubjectType: "user", Scope: "iam.admin"}},
		Writer: &testAuditWriter{},
	}
	request := httptest.NewRequest(http.MethodPost, "/v1/internal/audit-events", strings.NewReader(`{}`))
	request.Header.Set("Authorization", "Bearer user-token")
	reply, err := api.IngestAuditEvent(context.Background(), core.Invocation{Attributes: map[string]any{"api.request": request}})
	if err != nil {
		t.Fatal(err)
	}
	if reply.Attributes["api.status"] != http.StatusForbidden {
		t.Fatalf("reply=%+v", reply)
	}
}
