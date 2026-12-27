// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Persistent checkpoint store for shadow projection
// +----------------------------------------------------------------------
package infra

import (
	"context"
	"errors"
	"fmt"

	"github.com/darkerjoe/liongo/core"
	liongoprojection "github.com/darkerjoe/liongo/ddd/infrastructure/projection"
	"github.com/darkerjoe/lioniam/platform/database"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ShadowCheckpoints persists the last applied outbox sequence for the shadow
// projection. It intentionally has no lease because shadow runs are offline.
type ShadowCheckpoints struct {
	pool *pgxpool.Pool
}

func NewShadowCheckpoints(pool *pgxpool.Pool) *ShadowCheckpoints {
	return &ShadowCheckpoints{pool: pool}
}

var _ liongoprojection.CheckpointStore = (*ShadowCheckpoints)(nil)

func (s *ShadowCheckpoints) Load(ctx context.Context, projection string) (int64, error) {
	var position int64
	err := database.Conn(ctx, s.pool).QueryRow(ctx, `SELECT position FROM shadow_projection_checkpoints
		WHERE projection = $1`, projection).Scan(&position)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return 0, nil
		}
		return 0, fmt.Errorf("shadow checkpoint: load: %w", err)
	}
	return position, nil
}

func (s *ShadowCheckpoints) Save(ctx context.Context, _ core.Db, projection string, position int64, _ string) error {
	if position < 0 {
		return liongoprojection.ErrInvalidPosition
	}
	_, err := database.Conn(ctx, s.pool).Exec(ctx, `INSERT INTO shadow_projection_checkpoints (projection, position, updated_at)
		VALUES ($1, $2, now())
		ON CONFLICT (projection) DO UPDATE
		SET position = GREATEST(shadow_projection_checkpoints.position, EXCLUDED.position), updated_at = now()`,
		projection, position)
	if err != nil {
		return fmt.Errorf("shadow checkpoint: save: %w", err)
	}
	return nil
}

func (s *ShadowCheckpoints) Rewind(ctx context.Context, projection string, position int64) error {
	if position < 0 {
		return liongoprojection.ErrInvalidPosition
	}
	_, err := database.Conn(ctx, s.pool).Exec(ctx, `INSERT INTO shadow_projection_checkpoints (projection, position, updated_at)
		VALUES ($1, $2, now())
		ON CONFLICT (projection) DO UPDATE
		SET position = EXCLUDED.position, updated_at = now()`, projection, position)
	if err != nil {
		return fmt.Errorf("shadow checkpoint: rewind: %w", err)
	}
	return nil
}

func (s *ShadowCheckpoints) Reset(ctx context.Context, projection string) error {
	return s.Rewind(ctx, projection, 0)
}

// Align computes a safe shadow checkpoint for a target history table. It finds
// the first outbox history event missing from the target and positions the
// checkpoint before it; otherwise it advances to the latest outbox sequence.
func (s *ShadowCheckpoints) Align(ctx context.Context, projection, targetTable string) (int64, error) {
	switch targetTable {
	case LegacyHistoryTable, ShadowHistoryTable:
	default:
		return 0, fmt.Errorf("shadow checkpoint: invalid history target table %q", targetTable)
	}
	if s == nil || s.pool == nil {
		return 0, errors.New("shadow checkpoint: pool is missing")
	}
	var missingSequence int64
	err := database.Conn(ctx, s.pool).QueryRow(ctx, `SELECT o.sequence FROM outbox_events o
		WHERE (o.event_type LIKE 'application.%' OR o.event_type LIKE 'application_request.%'
			OR o.event_type LIKE 'user.%' OR o.event_type LIKE 'tenant.%')
		AND NOT EXISTS (SELECT 1 FROM `+targetTable+` h WHERE h.event_id = o.id)
		ORDER BY o.sequence LIMIT 1`).Scan(&missingSequence)
	position := int64(0)
	if err == nil {
		if missingSequence > 0 {
			position = missingSequence - 1
		}
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return 0, fmt.Errorf("shadow checkpoint: align find missing: %w", err)
	} else {
		if err := database.Conn(ctx, s.pool).QueryRow(ctx, `SELECT COALESCE(MAX(sequence), 0) FROM outbox_events`).Scan(&position); err != nil {
			return 0, fmt.Errorf("shadow checkpoint: align max: %w", err)
		}
	}
	if err := s.Rewind(ctx, projection, position); err != nil {
		return 0, err
	}
	return position, nil
}
