// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: 审计事件领域模型（M2）
// +----------------------------------------------------------------------
package domain

import (
	"context"
	"time"
)

// AuditEvent 是追加写审计事件；Metadata 必须为脱敏 JSON。
type AuditEvent struct {
	ID         string
	OccurredAt time.Time
	TenantID   string
	AppID      string
	ActorType  string
	ActorID    string
	ActorIP    string
	Action     string
	TargetType string
	TargetID   string
	Result     string
	Reason     string
	RequestID  string
	Metadata   []byte
}

type AuditFilter struct {
	TenantID  string
	ActorType string
	ActorID   string
	Action    string
	From      *time.Time
	To        *time.Time
	Limit     int
	Offset    int
}

type AuditQueryRepository interface {
	List(ctx context.Context, filter AuditFilter) ([]AuditEvent, int64, error)
}

// AuditWriter is the domain port for appending audit events.
type AuditWriter interface {
	Record(ctx context.Context, event AuditEvent) error
}
