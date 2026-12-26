// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Remote audit writer tests
// +----------------------------------------------------------------------
package projectionadmin

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	auditdomain "github.com/darkerjoe/lioniam/audit/domain"
)

func TestRemoteAuditWriter(t *testing.T) {
	var got map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer token" {
			t.Errorf("method=%s auth=%s", r.Method, r.Header.Get("Authorization"))
		}
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Errorf("decode: %v", err)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"code":0}`))
	}))
	defer server.Close()
	writer := NewRemoteAuditWriter(server.URL+"/v1/internal/audit-events", "token")
	err := writer.Record(context.Background(), auditdomain.AuditEvent{
		OccurredAt: time.Now().UTC(), TenantID: "tenant-1", ActorType: "user", ActorID: "user-1",
		Action: "projection.rebuild", TargetType: "projection", TargetID: "task-view", Result: "success",
		Metadata: []byte(`{"projection":"task-view"}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	if got["action"] != "projection.rebuild" || got["actor_id"] != "user-1" || got["metadata"] == nil {
		t.Fatalf("payload=%v", got)
	}
}
