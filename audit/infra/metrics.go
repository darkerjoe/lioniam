// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM audit/infra/metrics
// +----------------------------------------------------------------------
package infra

import (
	"context"
	"log/slog"
	"time"

	"github.com/darkerjoe/liongo/core"
)

// OutboxCollector 在抓取 /metrics 时读取 Outbox 队列的积压和租约状态。
type OutboxCollector struct {
	Store   *OutboxStore
	Logger  *slog.Logger
	Timeout time.Duration
}

// NewOutboxCollector 创建 Outbox 指标收集器。
func NewOutboxCollector(store *OutboxStore, logger *slog.Logger) *OutboxCollector {
	return &OutboxCollector{Store: store, Logger: logger, Timeout: 2 * time.Second}
}

// CollectMetrics 实现 Liongo 的指标收集接口。
func (c *OutboxCollector) CollectMetrics(m core.Metrics) {
	if c == nil || c.Store == nil || m == nil {
		return
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	stats, err := c.Store.Stats(ctx)
	if err != nil {
		if c.Logger != nil {
			c.Logger.Warn("outbox: metrics collection failed", "err", err)
		}
		return
	}
	m.Gauge("lioniam_outbox_pending", float64(stats.Pending), nil)
	m.Gauge("lioniam_outbox_claimed", float64(stats.Claimed), nil)
	m.Gauge("lioniam_outbox_expired_claims", float64(stats.ExpiredClaims), nil)
	m.Gauge("lioniam_outbox_due", float64(stats.Due), nil)
	m.Gauge("lioniam_outbox_oldest_due_age_seconds", stats.OldestDueAgeSeconds, nil)
}
