// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Metrics wrapper for Liongo ops/admin audit events
// +----------------------------------------------------------------------
package observability

import (
	"context"

	"github.com/darkerjoe/liongo/core"
	"github.com/darkerjoe/liongo/ops/admin"
)

// AdminAuditor wraps an ops/admin auditor and records decision metrics.
type AdminAuditor struct {
	Next    admin.Auditor
	Metrics core.Metrics
}

func (a *AdminAuditor) Record(ctx context.Context, event admin.AuditEvent) error {
	if a.Metrics != nil {
		tags := map[string]string{
			"component": event.Component, "action": event.Action, "result": event.Result,
		}
		a.Metrics.Counter("lioniam_ops_admin_audit_events_total", 1, tags)
		if !event.Success {
			a.Metrics.Counter("lioniam_ops_admin_action_failures_total", 1, tags)
		}
	}
	if a.Next == nil {
		return nil
	}
	return a.Next.Record(ctx, event)
}
