// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: identity/service generic authentication audit defaults tests
// +----------------------------------------------------------------------
package service

import (
	"context"
	"testing"
	"time"

	auditdomain "github.com/darkerjoe/lioniam/audit/domain"
	"github.com/darkerjoe/lioniam/platform/clock"
)

func TestGenericAuthenticationAuditDefaults(t *testing.T) {
	now := time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC)
	audit := &fakeAudit{}
	svc := &AuthenticationService{opts: AuthenticationOptions{
		Audit: audit, Clock: clock.Fixed{At: now},
	}}
	if err := svc.recordAudit(context.Background(), auditdomain.AuditEvent{ActorIP: "not-an-ip"}); err != nil {
		t.Fatalf("recordAudit: %v", err)
	}
	if len(audit.events) != 1 {
		t.Fatalf("audit events = %+v", audit.events)
	}
	event := audit.events[0]
	if event.ID == "" || event.OccurredAt.IsZero() || event.ActorType != "system" ||
		event.Result != "success" || event.ActorIP != "" {
		t.Fatalf("normalized audit event = %+v", event)
	}
	svc.opts.Audit = nil
	if err := svc.recordAudit(context.Background(), auditdomain.AuditEvent{}); err != nil {
		t.Fatalf("recordAudit without writer: %v", err)
	}
}
