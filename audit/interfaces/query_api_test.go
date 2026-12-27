// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Audit query and ingestion API coverage tests
// +----------------------------------------------------------------------
package interfaces

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/darkerjoe/liongo/core"
	"github.com/darkerjoe/liongo/ddd/application/dto"
	"github.com/darkerjoe/liongo/ddd/infrastructure/dao"
	auditdomain "github.com/darkerjoe/lioniam/audit/domain"
	auditservice "github.com/darkerjoe/lioniam/audit/service"
	oauthservice "github.com/darkerjoe/lioniam/oauth/service"
)

type auditQueryTokens struct {
	token oauthservice.AccessToken
	err   error
}

func (t auditQueryTokens) VerifyAccessToken(context.Context, string) (oauthservice.AccessToken, error) {
	return t.token, t.err
}

type auditQueryAuthz struct {
	platformErr error
	tenantErr   error
}

func (a auditQueryAuthz) CheckPlatformAdmin(context.Context, string) error {
	return a.platformErr
}

func (a auditQueryAuthz) CheckTenantPermission(context.Context, string, string, string) error {
	return a.tenantErr
}

type auditQueryReader struct {
	query dao.Query
	err   error
}

func (r *auditQueryReader) Find(context.Context, string) (auditservice.AuditEventDTO, error) {
	return auditservice.AuditEventDTO{}, dao.ErrNotFound
}

func (r *auditQueryReader) List(_ context.Context, query dao.Query) (dto.PageResult[auditservice.AuditEventDTO], error) {
	r.query = query
	if r.err != nil {
		return dto.PageResult[auditservice.AuditEventDTO]{}, r.err
	}
	return dto.PageResult[auditservice.AuditEventDTO]{
		Items: []auditservice.AuditEventDTO{{ID: "audit-1", Action: "application.created", ActorType: "user"}},
		Total: 1, Page: query.Page.Page, PageSize: query.Page.PageSize,
	}, nil
}

type auditQueryWriter struct {
	err   error
	event auditdomain.AuditEvent
}

func (w *auditQueryWriter) Record(_ context.Context, event auditdomain.AuditEvent) error {
	if w.err != nil {
		return w.err
	}
	w.event = event
	return nil
}

func auditQueryInvocation(method, target, body string, token string) core.Invocation {
	request := httptest.NewRequest(method, target, strings.NewReader(body))
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	return core.Invocation{Attributes: map[string]any{"api.request": request}}
}

func auditAdminToken() oauthservice.AccessToken {
	return oauthservice.AccessToken{SubjectID: "019b0000-0000-7000-8000-000000004001", SubjectType: "user", Scope: "iam.admin"}
}

func auditClientToken() oauthservice.AccessToken {
	return oauthservice.AccessToken{SubjectID: "019b0000-0000-7000-8000-000000004002", SubjectType: "client", Scope: "iam.audit.write"}
}

func auditQueryAPI(tokens TokenVerifier, authz PermissionChecker, writer AuditWriter) *API {
	return &API{Tokens: tokens, Authz: authz, Writer: writer, Service: &auditservice.QueryService{}}
}

func auditStatus(t *testing.T, reply core.Reply, err error) int {
	t.Helper()
	if err != nil {
		t.Fatalf("handler error: %v", err)
	}
	status, ok := reply.Attributes["api.status"].(int)
	if !ok {
		t.Fatalf("reply has no api.status: %+v", reply)
	}
	return status
}

func TestAuditAdminEventsUnavailableAndValidation(t *testing.T) {
	ctx := context.Background()
	if reply, err := (&API{}).AdminAuditEvents(ctx, core.Invocation{}); auditStatus(t, reply, err) != http.StatusServiceUnavailable {
		t.Fatal("missing service must return 503")
	}
	api := auditQueryAPI(auditQueryTokens{token: auditAdminToken()}, auditQueryAuthz{}, &auditQueryWriter{})
	if reply, err := api.AdminAuditEvents(ctx, core.Invocation{}); auditStatus(t, reply, err) != http.StatusBadRequest {
		t.Fatal("missing http request must return 400")
	}
	if reply, err := api.AdminAuditEvents(ctx, auditQueryInvocation(http.MethodPost, "/", "", "token")); auditStatus(t, reply, err) != http.StatusMethodNotAllowed {
		t.Fatal("non-GET request must return 405")
	}
	tests := []struct {
		name   string
		tokens TokenVerifier
		authz  PermissionChecker
		target string
		want   int
	}{
		{"missing token", auditQueryTokens{err: errors.New("invalid")}, auditQueryAuthz{}, "/", http.StatusUnauthorized},
		{"wrong token type", auditQueryTokens{token: oauthservice.AccessToken{SubjectType: "client", Scope: "iam.admin"}}, auditQueryAuthz{}, "/", http.StatusForbidden},
		{"missing admin scope", auditQueryTokens{token: oauthservice.AccessToken{SubjectType: "user", Scope: "openid"}}, auditQueryAuthz{}, "/", http.StatusForbidden},
		{"platform admin denied", auditQueryTokens{token: auditAdminToken()}, auditQueryAuthz{platformErr: errors.New("denied")}, "/", http.StatusForbidden},
		{"tenant permission denied", auditQueryTokens{token: auditAdminToken()}, auditQueryAuthz{tenantErr: errors.New("denied")}, "/?tenant_id=019b0000-0000-7000-8000-000000004003", http.StatusForbidden},
		{"invalid page", auditQueryTokens{token: auditAdminToken()}, auditQueryAuthz{}, "/?page=0", http.StatusBadRequest},
		{"invalid size", auditQueryTokens{token: auditAdminToken()}, auditQueryAuthz{}, "/?size=101", http.StatusBadRequest},
		{"invalid from", auditQueryTokens{token: auditAdminToken()}, auditQueryAuthz{}, "/?from=not-a-time", http.StatusBadRequest},
		{"invalid to", auditQueryTokens{token: auditAdminToken()}, auditQueryAuthz{}, "/?to=not-a-time", http.StatusBadRequest},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			api := &API{
				Tokens: test.tokens, Authz: test.authz, Writer: &auditQueryWriter{},
				Service: &auditservice.QueryService{},
			}
			reply, err := api.AdminAuditEvents(ctx, auditQueryInvocation(http.MethodGet, test.target, "", "token"))
			if status := auditStatus(t, reply, err); status != test.want {
				t.Fatalf("status = %d, want %d", status, test.want)
			}
		})
	}
}

func TestAuditAdminEventsQueryServiceMapping(t *testing.T) {
	ctx := context.Background()
	reader := &auditQueryReader{}
	queryService, err := auditservice.NewQueryService(reader)
	if err != nil {
		t.Fatalf("NewQueryService: %v", err)
	}
	api := &API{
		Service: queryService, Tokens: auditQueryTokens{token: auditAdminToken()}, Authz: auditQueryAuthz{},
	}
	target := "/?tenant_id=019b0000-0000-7000-8000-000000004003&actor_type=user&actor_id=user-1&action=application.created" +
		"&from=2026-01-02T03:04:05Z&to=2026-01-03T03:04:05Z&page=2&size=10"
	reply, err := api.AdminAuditEvents(ctx, auditQueryInvocation(http.MethodGet, target, "", "token"))
	if status := auditStatus(t, reply, err); status != http.StatusOK {
		t.Fatalf("status = %d, want 200", status)
	}
	if reader.query.Page.Page != 2 || reader.query.Page.PageSize != 10 {
		t.Fatalf("query page = %+v", reader.query.Page)
	}
	if reader.query.Filters["tenant_id"] != "019b0000-0000-7000-8000-000000004003" ||
		reader.query.Filters["actor_type"] != "user" || reader.query.Filters["accept"] != nil {
		t.Fatalf("query filters = %+v", reader.query.Filters)
	}
	if _, ok := reader.query.Filters["from"].(time.Time); !ok {
		t.Fatalf("from filter = %#v", reader.query.Filters["from"])
	}
	envelope, ok := reply.Data.(core.Envelope)
	if !ok || envelope.Meta == nil || envelope.Meta.Total != 1 || envelope.Meta.Pages != 1 {
		t.Fatalf("reply data = %+v", reply.Data)
	}

	reader.err = errors.New("query failed")
	reply, err = api.AdminAuditEvents(ctx, auditQueryInvocation(http.MethodGet, "/", "", "token"))
	if status := auditStatus(t, reply, err); status != http.StatusInternalServerError {
		t.Fatalf("query failure status = %d, want 500", status)
	}
}

func TestAuditIngestEndpointValidation(t *testing.T) {
	ctx := context.Background()
	if reply, err := (&API{}).IngestAuditEvent(ctx, core.Invocation{}); auditStatus(t, reply, err) != http.StatusServiceUnavailable {
		t.Fatal("missing writer and tokens must return 503")
	}
	api := auditQueryAPI(auditQueryTokens{token: auditClientToken()}, auditQueryAuthz{}, &auditQueryWriter{})
	if reply, err := api.AdminAuditEvents(ctx, core.Invocation{}); auditStatus(t, reply, err) != http.StatusBadRequest {
		t.Fatal("audit API must reject missing request")
	}
	if reply, err := (&API{Tokens: auditQueryTokens{token: auditClientToken()}, Writer: &auditQueryWriter{}}).IngestAuditEvent(
		ctx, auditQueryInvocation(http.MethodPost, "/", "", "")); auditStatus(t, reply, err) != http.StatusUnauthorized {
		t.Fatal("ingest without token must return 401")
	}
	if reply, err := (&API{Tokens: auditQueryTokens{token: oauthservice.AccessToken{SubjectType: "user", Scope: "iam.audit.write"}}, Writer: &auditQueryWriter{}}).IngestAuditEvent(
		ctx, auditQueryInvocation(http.MethodPost, "/", `{"actor_type":"user","action":"x"}`, "token")); auditStatus(t, reply, err) != http.StatusForbidden {
		t.Fatal("user token on ingest must return 403")
	}
	if reply, err := (&API{Tokens: auditQueryTokens{token: auditClientToken()}, Writer: &auditQueryWriter{}}).IngestAuditEvent(
		ctx, auditQueryInvocation(http.MethodGet, "/", "", "token")); auditStatus(t, reply, err) != http.StatusMethodNotAllowed {
		t.Fatal("non-POST ingest must return 405")
	}
	if reply, err := (&API{Tokens: auditQueryTokens{token: auditClientToken()}, Writer: &auditQueryWriter{}}).IngestAuditEvent(
		ctx, auditQueryInvocation(http.MethodPost, "/", `{`, "token")); auditStatus(t, reply, err) != http.StatusBadRequest {
		t.Fatal("invalid ingest JSON must return 400")
	}
	if reply, err := (&API{Tokens: auditQueryTokens{token: auditClientToken()}, Writer: &auditQueryWriter{}}).IngestAuditEvent(
		ctx, auditQueryInvocation(http.MethodPost, "/", `{"actor_type":"user"}`, "token")); auditStatus(t, reply, err) != http.StatusBadRequest {
		t.Fatal("ingest without action must return 400")
	}
	failing := &auditQueryWriter{err: errors.New("write failed")}
	if reply, err := (&API{Tokens: auditQueryTokens{token: auditClientToken()}, Writer: failing}).IngestAuditEvent(
		ctx, auditQueryInvocation(http.MethodPost, "/", `{"actor_type":"user","action":"x"}`, "token")); auditStatus(t, reply, err) != http.StatusInternalServerError {
		t.Fatal("writer failure must return 500")
	}
}

func TestAuditQueryHelpers(t *testing.T) {
	if !hasScope("iam.audit.write openid", "iam.audit.write") || hasScope("openid", "iam.audit.write") {
		t.Fatal("hasScope result is wrong")
	}
	if _, err := rawRequest(core.Invocation{}); err == nil {
		t.Fatal("rawRequest without request must fail")
	}
	api := &API{}
	if status, _ := api.fail(errUnauthorized).Attributes["api.status"].(int); status != http.StatusUnauthorized {
		t.Fatalf("unauthorized mapping = %d", status)
	}
	if status, _ := api.fail(errForbidden).Attributes["api.status"].(int); status != http.StatusForbidden {
		t.Fatalf("forbidden mapping = %d", status)
	}
	if status, _ := api.fail(errors.New("other")).Attributes["api.status"].(int); status != http.StatusForbidden {
		t.Fatalf("default mapping = %d", status)
	}
}
