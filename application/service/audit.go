// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: 应用与目录用例审计辅助（M3）
// +----------------------------------------------------------------------
package service

import (
	"context"

	auditdomain "github.com/darkerjoe/lioniam/audit/domain"
	"github.com/darkerjoe/lioniam/platform/ids"
)

func (s *Service) recordAudit(ctx context.Context, event auditdomain.AuditEvent) error {
	if s.opts.Audit == nil {
		return nil
	}
	if event.ID == "" {
		id, err := ids.New()
		if err != nil {
			return err
		}
		event.ID = id
	}
	if event.OccurredAt.IsZero() {
		event.OccurredAt = s.opts.Clock.Now().UTC()
	}
	if event.Result == "" {
		event.Result = "success"
	}
	if len(event.Metadata) == 0 {
		event.Metadata = []byte(`{}`)
	}
	return s.opts.Audit.Record(ctx, event)
}

func actorType(actorUserID string) string {
	if actorUserID == "" {
		return "system"
	}
	return "user"
}
