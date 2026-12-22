// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM Go SDK 契约测试（M4）
// +----------------------------------------------------------------------
package lioniam

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/darkerjoe/liongo/core"
)

func writeEnvelope(w http.ResponseWriter, data any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "message": "ok", "data": data})
}

func TestClientRuntimeMethods(t *testing.T) {
	var calls []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.Method+" "+r.URL.Path)
		if got := r.Header.Get("Authorization"); got != "Bearer test-token" {
			t.Fatalf("authorization = %q", got)
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/principals/resolve":
			writeEnvelope(w, map[string]any{
				"user_id": "user-1", "subject_id": "user-1", "subject_type": "user",
				"display_name": "User One", "email": "user@example.com", "email_verified": true,
				"tenant_ids": []string{"tenant-1"}, "platform_admin": false,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/authz/authorize":
			var body AuthorizeRequest
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatalf("decode authorize: %v", err)
			}
			if body.TenantID != "tenant-1" || body.Resource.Type != "document" || body.Action != "read" {
				t.Fatalf("authorize body = %+v", body)
			}
			writeEnvelope(w, map[string]any{
				"allow": true, "reason": "role_permission", "policy_version": "7",
				"scope":  map[string]any{"tenant_id": "tenant-1", "owner_ids": []string{}, "resource_ids": []string{}},
				"fields": map[string][]string{"read": {"*"}, "write": {"*"}},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/authz/authorize:batch":
			var body struct {
				Requests []AuthorizeRequest `json:"requests"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatalf("decode batch: %v", err)
			}
			if len(body.Requests) != 2 {
				t.Fatalf("batch requests = %d", len(body.Requests))
			}
			writeEnvelope(w, []map[string]any{
				{"allow": true, "reason": "role_permission", "policy_version": "7", "scope": map[string]any{"tenant_id": "tenant-1"}},
				{"allow": false, "reason": "no_matching_policy", "policy_version": "7", "scope": map[string]any{"tenant_id": "tenant-1"}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/authz/revision":
			if r.URL.Query().Get("tenant_id") != "tenant-1" {
				t.Fatalf("revision tenant = %q", r.URL.Query().Get("tenant_id"))
			}
			writeEnvelope(w, map[string]any{"tenant_id": "tenant-1", "policy_version": "7"})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/grants":
			writeEnvelope(w, map[string]any{
				"id": "grant-1", "tenant_id": "tenant-1", "resource_type": "document",
				"resource_id": "doc-1", "subject_type": "user", "subject_id": "user-1",
				"permission_key": "example.document.read", "granted_by_user_id": "admin-1",
				"created_at": "2026-01-01T00:00:00Z",
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/grants":
			writeEnvelope(w, []map[string]any{{"id": "grant-1", "tenant_id": "tenant-1"}})
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/grants/grant-1":
			writeEnvelope(w, map[string]any{})
		default:
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
	}))
	defer server.Close()

	client, err := NewClient(ClientConfig{BaseURL: server.URL, Token: "test-token"})
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	ctx := context.Background()
	principal, err := client.Resolve(ctx, "tenant-1")
	if err != nil || principal.UserID != "user-1" {
		t.Fatalf("resolve = %+v, %v", principal, err)
	}
	decision, err := client.Authorize(ctx, AuthorizeRequest{
		TenantID: "tenant-1", Resource: Resource{Type: "document", ID: "doc-1"}, Action: "read",
	})
	if err != nil || !decision.Allow || decision.PolicyVersion != "7" {
		t.Fatalf("authorize = %+v, %v", decision, err)
	}
	batch, err := client.BatchAuthorize(ctx, []AuthorizeRequest{
		{TenantID: "tenant-1", Resource: Resource{Type: "document", ID: "doc-1"}, Action: "read"},
		{TenantID: "tenant-1", Resource: Resource{Type: "document", ID: "doc-1"}, Action: "write"},
	})
	if err != nil || len(batch) != 2 || !batch[0].Allow || batch[1].Allow {
		t.Fatalf("batch = %+v, %v", batch, err)
	}
	version, err := client.Revision(ctx, "tenant-1")
	if err != nil || version != "7" {
		t.Fatalf("revision = %q, %v", version, err)
	}
	if _, err := client.CreateGrant(ctx, CreateGrantRequest{
		TenantID: "tenant-1", ResourceType: "document", ResourceID: "doc-1",
		SubjectID: "user-1", PermissionKey: "example.document.read",
	}); err != nil {
		t.Fatalf("create grant: %v", err)
	}
	grants, err := client.ListGrants(ctx, GrantFilter{TenantID: "tenant-1"})
	if err != nil || len(grants) != 1 || grants[0].ID != "grant-1" {
		t.Fatalf("list grants = %+v, %v", grants, err)
	}
	if err := client.DeleteGrant(ctx, "grant-1"); err != nil {
		t.Fatalf("delete grant: %v", err)
	}
	if len(calls) != 7 {
		t.Fatalf("calls = %v", calls)
	}
}

func TestClientTokenProviderAndError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer dynamic-token" {
			t.Fatalf("authorization = %q", r.Header.Get("Authorization"))
		}
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"code":40300,"message":"无权限执行该操作"}`))
	}))
	defer server.Close()
	client, err := NewClient(ClientConfig{
		BaseURL: server.URL,
		TokenProvider: func(context.Context) (string, error) {
			return "dynamic-token", nil
		},
	})
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	_, err = client.Authorize(context.Background(), AuthorizeRequest{
		TenantID: "tenant-1", Resource: Resource{Type: "document", ID: "doc-1"}, Action: "read",
	})
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusForbidden || apiErr.Code != 40300 {
		t.Fatalf("authorize error = %v", err)
	}
}

func TestAuthorizerMapping(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body AuthorizeRequest
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatalf("decode: %v", err)
		}
		if body.TenantID != "tenant-1" || body.Resource.Type != "document" || body.Resource.ID != "doc-1" ||
			body.Action != "read" || body.Context["source"] != "test" {
			t.Fatalf("mapped request = %+v", body)
		}
		writeEnvelope(w, map[string]any{
			"allow": true, "reason": "role_permission", "policy_version": "9",
			"scope":  map[string]any{"tenant_id": "tenant-1", "owner_ids": []string{"owner-1"}, "resource_ids": []string{"doc-1"}},
			"fields": map[string][]string{"read": {"title"}, "write": {"title"}},
		})
	}))
	defer server.Close()
	client, err := NewClient(ClientConfig{BaseURL: server.URL, Token: "test-token"})
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	authorizer := NewAuthorizer(client)
	decision, err := authorizer.Authorize(context.Background(), core.AuthzRequest{
		Subject:  core.Subject{ID: "user-1", Type: "user", TenantID: "tenant-1"},
		Resource: core.Resource{Type: "document", ID: "doc-1"},
		Action:   "read", Context: map[string]any{"source": "test"},
	})
	if err != nil {
		t.Fatalf("authorize: %v", err)
	}
	if !decision.Allow || decision.PolicyVersion != "9" || decision.Scope.TenantID != "tenant-1" ||
		len(decision.Fields.Read) != 1 || decision.Fields.Read[0] != "title" {
		t.Fatalf("decision = %+v", decision)
	}
	if _, err := authorizer.Authorize(context.Background(), core.AuthzRequest{
		Subject: core.Subject{ID: "user-1", Type: "service"}, Resource: core.Resource{Type: "document", ID: "doc-1"}, Action: "read",
	}); !errors.Is(err, core.ErrPolicyInvalid) {
		t.Fatalf("subject type error = %v", err)
	}
	if _, err := authorizer.Authorize(context.Background(), core.AuthzRequest{
		Subject: core.Subject{ID: "user-1", Type: "user"}, Resource: core.Resource{Type: "document", ID: "doc-1"}, Action: "read",
	}); !errors.Is(err, core.ErrTenantRequired) {
		t.Fatalf("tenant required error = %v", err)
	}
}

func TestTokenRequired(t *testing.T) {
	client, err := NewClient(ClientConfig{BaseURL: "http://127.0.0.1:1"})
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	if _, err := client.Resolve(context.Background(), ""); !errors.Is(err, ErrMissingToken) {
		t.Fatalf("missing token error = %v", err)
	}
}
