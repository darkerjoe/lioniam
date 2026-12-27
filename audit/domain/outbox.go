// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Outbox 事件与仓储端口
// +----------------------------------------------------------------------
package domain

import (
	"context"
	"encoding/json"
	"time"
)

// OutboxEvent 是一条待投递的事务性 Outbox 事件。
type OutboxEvent struct {
	ID            string
	Sequence      int64
	EventType     string
	AggregateType string
	AggregateID   string
	Payload       json.RawMessage
	CreatedAt     time.Time
	AvailableAt   time.Time
	Attempts      int
}

// EventEmailSend 是邮件发送 Outbox 事件类型。
const EventEmailSend = "email.send"

// EmailSendPayload 是 email.send 事件的载荷。
type EmailSendPayload struct {
	To      []string `json:"to"`
	Subject string   `json:"subject"`
	Text    string   `json:"text,omitempty"`
	// TextCiphertext 是 AES-256-GCM 加密后的正文（base64 nonce||ciphertext）；生产环境必须使用，Text 只用于历史/开发测试事件。
	TextCiphertext string `json:"text_ciphertext,omitempty"`
}

// OutboxRepository 提供待投递事件的读取与状态更新。
type OutboxRepository interface {
	// ClaimPending 抢占到期事件并设置租约，多 Worker 可安全并发拉取。
	ClaimPending(ctx context.Context, workerID string, limit int, lease time.Duration) ([]OutboxEvent, error)
	FetchPending(ctx context.Context, limit int) ([]OutboxEvent, error)
	MarkPublished(ctx context.Context, id, workerID string) error
	MarkFailed(ctx context.Context, id, workerID string, cause error) error
	CleanupPublished(ctx context.Context, before time.Time) (int64, error)
}

// OutboxStats 是 Outbox 队列的运维观测快照。
type OutboxStats struct {
	Pending             int64
	Claimed             int64
	ExpiredClaims       int64
	Due                 int64
	OldestDueAgeSeconds float64
}
