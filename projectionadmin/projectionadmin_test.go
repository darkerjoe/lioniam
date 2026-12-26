// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM projection admin authorizer and auditor tests
// +----------------------------------------------------------------------
package projectionadmin

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/darkerjoe/liongo/ddd/infrastructure/projection"
	auditdomain "github.com/darkerjoe/lioniam/audit/domain"
	"github.com/darkerjoe/lioniam/oauth/service"
)

type fakeTokenVerifier struct {
	access service.AccessToken
	err    error
}

func (v fakeTokenVerifier) VerifyAccessToken(context.Context, string) (service.AccessToken, error) {
	return v.access, v.err
}

type fakePermissionChecker struct {
	platformAdmin bool
	tenantAllowed bool
	permission    string
	tenantID      string
}

func (c *fakePermissionChecker) CheckPlatformAdmin(context.Context, string) error {
	if !c.platformAdmin {
		return errors.New("not platform admin")
	}
	return nil
}

func (c *fakePermissionChecker) CheckTenantPermission(_ context.Context, _ string, tenantID, permission string) error {
	c.tenantID = tenantID
	c.permission = permission
	if !c.tenantAllowed {
		return errors.New("not allowed")
	}
	return nil
}

func TestAuthorizerPlatformAndTenant(t *testing.T) {
	checker := &fakePermissionChecker{platformAdmin: true, tenantAllowed: true}
	authorizer := NewAuthorizer(fakeTokenVerifier{access: service.AccessToken{
		SubjectID: "user-1", SubjectType: "user", ClientID: "client-1", Scope: "iam.admin",
	}}, checker)
	request := httptest.NewRequest(http.MethodPost, "/rebuild", nil)
	request.Header.Set("Authorization", "Bearer token")
	identity, err := authorizer.AuthorizeAdmin(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if identity.SubjectID != "user-1" || identity.TenantID != "" {
		t.Fatalf("identity=%+v", identity)
	}
	request.Header.Set(DefaultTenantHeader, "tenant-1")
	identity, err = authorizer.AuthorizeAdmin(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if identity.TenantID != "tenant-1" || checker.tenantID != "tenant-1" || checker.permission != DefaultRequiredPermission {
		t.Fatalf("identity=%+v checker=%+v", identity, checker)
	}
}

func TestAuthorizerRejectsInvalidRequests(t *testing.T) {
	authorizer := NewAuthorizer(fakeTokenVerifier{access: service.AccessToken{SubjectID: "u", SubjectType: "user", Scope: "openid"}}, &fakePermissionChecker{})
	request := httptest.NewRequest(http.MethodPost, "/rebuild", nil)
	if _, err := authorizer.AuthorizeAdmin(context.Background(), request); !errors.Is(err, projection.ErrAdminUnauthorized) {
		t.Fatalf("missing bearer err=%v", err)
	}
	request.Header.Set("Authorization", "Bearer token")
	if _, err := authorizer.AuthorizeAdmin(context.Background(), request); !errors.Is(err, projection.ErrAdminForbidden) {
		t.Fatalf("missing scope err=%v", err)
	}
}

type fakeAuditWriter struct {
	events []auditdomain.AuditEvent
}

func (w *fakeAuditWriter) Record(_ context.Context, event auditdomain.AuditEvent) error {
	w.events = append(w.events, event)
	return nil
}

func TestAuditorRecordMaintenance(t *testing.T) {
	writer := &fakeAuditWriter{}
	auditor := NewAuditor(writer)
	auditor.Now = func() time.Time { return time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC) }
	err := auditor.RecordMaintenance(context.Background(), projection.MaintenanceEvent{
		Action: "rebuild", Projection: "task-view",
		Identity: projection.AdminIdentity{SubjectID: "user-1", SubjectType: "user", TenantID: "tenant-1"},
		Success:  false, Error: "boom", RequestID: "req-1", RemoteAddr: "127.0.0.1:1234",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(writer.events) != 1 {
		t.Fatalf("events=%d", len(writer.events))
	}
	event := writer.events[0]
	if event.ID == "" || event.Action != "projection.rebuild" || event.TargetType != "projection" || event.TargetID != "task-view" || event.Result != "failure" || event.ActorID != "user-1" || event.TenantID != "tenant-1" || event.ActorIP != "127.0.0.1" {
		t.Fatalf("event=%+v", event)
	}
}
