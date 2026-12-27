// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Readiness guard for the shadow history read model
// +----------------------------------------------------------------------
package infra

import (
	"context"
	"fmt"

	"github.com/darkerjoe/lioniam/platform/database"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ValidateShadowHistoryReady refuses to serve the shadow read model while
// legacy history rows have not been backfilled into it.
func ValidateShadowHistoryReady(ctx context.Context, pool *pgxpool.Pool) error {
	if pool == nil {
		return fmt.Errorf("history switch: database is required")
	}
	var missing int64
	err := database.Conn(ctx, pool).QueryRow(ctx, `SELECT COUNT(*) FROM domain_event_history legacy
		WHERE NOT EXISTS (SELECT 1 FROM domain_event_history_shadow shadow
			WHERE shadow.event_id = legacy.event_id)`).Scan(&missing)
	if err != nil {
		return fmt.Errorf("history switch: shadow history read model is not ready (apply migrations and run history-backfill): %w", err)
	}
	if missing > 0 {
		return fmt.Errorf("history switch: %d legacy history events are missing from domain_event_history_shadow; run: lioniam-admin history-backfill -from legacy -to shadow", missing)
	}
	return nil
}
