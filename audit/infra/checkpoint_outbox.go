// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Outbox repository with checkpoint-aware cleanup
// +----------------------------------------------------------------------
package infra

import (
	"context"
	"fmt"
	"time"

	"github.com/darkerjoe/lioniam/platform/database"
)

// CheckpointOutboxRepository delegates outbox operations but refuses to clean
// rows beyond the shadow projector's durable checkpoint.
type CheckpointOutboxRepository struct {
	*OutboxStore
	projection string
}

func NewCheckpointOutboxRepository(store *OutboxStore, projection string) *CheckpointOutboxRepository {
	return &CheckpointOutboxRepository{OutboxStore: store, projection: projection}
}

func (r *CheckpointOutboxRepository) CleanupPublished(ctx context.Context, before time.Time) (int64, error) {
	if r == nil || r.OutboxStore == nil || r.OutboxStore.pool == nil {
		return 0, nil
	}
	tag, err := database.Conn(ctx, r.OutboxStore.pool).Exec(ctx, `DELETE FROM outbox_events
		WHERE published_at IS NOT NULL
		  AND created_at < $1
		  AND sequence <= COALESCE((SELECT position FROM shadow_projection_checkpoints WHERE projection = $2), 0)
		`, before, r.projection)
	if err != nil {
		return 0, fmt.Errorf("audit outbox: checkpoint cleanup: %w", err)
	}
	return tag.RowsAffected(), nil
}
