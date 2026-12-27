// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Metrics collector for the shadow history read model
// +----------------------------------------------------------------------
package infra

import (
	"context"
	"log/slog"
	"time"

	"github.com/darkerjoe/liongo/core"
	"github.com/darkerjoe/lioniam/platform/database"
	"github.com/jackc/pgx/v5/pgxpool"
)

// HistoryCollector samples the shadow checkpoint and history read models on
// every Prometheus scrape.
type HistoryCollector struct {
	Pool       *pgxpool.Pool
	Projection string
	Logger     *slog.Logger
	Timeout    time.Duration
}

func NewHistoryCollector(pool *pgxpool.Pool, projection string, logger *slog.Logger) *HistoryCollector {
	return &HistoryCollector{Pool: pool, Projection: projection, Logger: logger, Timeout: 2 * time.Second}
}

func (c *HistoryCollector) CollectMetrics(metrics core.Metrics) {
	if c == nil || c.Pool == nil || metrics == nil {
		return
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	var (
		checkpoint, outboxMax, legacyCount, shadowCount int64
		leaseActive                                     bool
	)
	err := database.Conn(ctx, c.Pool).QueryRow(ctx, `SELECT
		COALESCE((SELECT position FROM shadow_projection_checkpoints WHERE projection = $1), 0),
		COALESCE((SELECT MAX(sequence) FROM outbox_events), 0),
		(SELECT COUNT(*) FROM domain_event_history),
		(SELECT COUNT(*) FROM domain_event_history_shadow),
		EXISTS (SELECT 1 FROM shadow_projection_checkpoints
			WHERE projection = $1 AND lease_owner <> '' AND lease_until > now())`, c.Projection).Scan(
		&checkpoint, &outboxMax, &legacyCount, &shadowCount, &leaseActive)
	if err != nil {
		if c.Logger != nil {
			c.Logger.Warn("history: metrics collection failed", "err", err)
		}
		return
	}
	lag := outboxMax - checkpoint
	if lag < 0 {
		lag = 0
	}
	metrics.Gauge("lioniam_history_shadow_checkpoint_position", float64(checkpoint), nil)
	metrics.Gauge("lioniam_history_outbox_max_sequence", float64(outboxMax), nil)
	metrics.Gauge("lioniam_history_shadow_checkpoint_lag", float64(lag), nil)
	metrics.Gauge("lioniam_history_legacy_events", float64(legacyCount), nil)
	metrics.Gauge("lioniam_history_shadow_events", float64(shadowCount), nil)
	leaseValue := 0.0
	if leaseActive {
		leaseValue = 1
	}
	metrics.Gauge("lioniam_history_shadow_lease_active", leaseValue, nil)
}
