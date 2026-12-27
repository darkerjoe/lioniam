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
	"time"

	"github.com/darkerjoe/liongo/core"
	liongoprojection "github.com/darkerjoe/liongo/ddd/infrastructure/projection"
	"github.com/darkerjoe/lioniam/platform/database"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ShadowCheckpoints persists the last applied outbox sequence for the shadow
// projection and supports a lease for multi-worker ownership.
type ShadowCheckpoints struct {
	pool *pgxpool.Pool
}

func NewShadowCheckpoints(pool *pgxpool.Pool) *ShadowCheckpoints {
	return &ShadowCheckpoints{pool: pool}
}

var (
	_ liongoprojection.CheckpointStore = (*ShadowCheckpoints)(nil)
	_ liongoprojection.LeaseStore      = (*ShadowCheckpoints)(nil)
)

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

func (s *ShadowCheckpoints) Save(ctx context.Context, _ core.Db, projection string, position int64, owner string) error {
	if position < 0 {
		return liongoprojection.ErrInvalidPosition
	}
	if owner == "" {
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
	tag, err := database.Conn(ctx, s.pool).Exec(ctx, `UPDATE shadow_projection_checkpoints
		SET position = GREATEST(position, $1), updated_at = now()
		WHERE projection = $2 AND lease_owner = $3`, position, projection, owner)
	if err != nil {
		return fmt.Errorf("shadow checkpoint: save: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return liongoprojection.ErrLeaseLost
	}
	return nil
}

func (s *ShadowCheckpoints) Rewind(ctx context.Context, projection string, position int64) error {
	if position < 0 {
		return liongoprojection.ErrInvalidPosition
	}
	_, err := database.Conn(ctx, s.pool).Exec(ctx, `INSERT INTO shadow_projection_checkpoints
		(projection, position, lease_owner, lease_until, updated_at)
		VALUES ($1, $2, '', NULL, now())
		ON CONFLICT (projection) DO UPDATE
		SET position = EXCLUDED.position, lease_owner = '', lease_until = NULL, updated_at = now()`, projection, position)
	if err != nil {
		return fmt.Errorf("shadow checkpoint: rewind: %w", err)
	}
	return nil
}

func (s *ShadowCheckpoints) Claim(ctx context.Context, projection, owner string, ttl time.Duration) (bool, error) {
	if owner == "" || ttl <= 0 {
		return false, liongoprojection.ErrInvalidLease
	}
	now := time.Now().UTC()
	if _, err := database.Conn(ctx, s.pool).Exec(ctx, `INSERT INTO shadow_projection_checkpoints
		(projection, position, lease_owner, lease_until, updated_at)
		VALUES ($1, 0, '', NULL, $2)
		ON CONFLICT (projection) DO NOTHING`, projection, now); err != nil {
		return false, fmt.Errorf("shadow checkpoint: ensure row: %w", err)
	}
	tag, err := database.Conn(ctx, s.pool).Exec(ctx, `UPDATE shadow_projection_checkpoints
		SET lease_owner = $1, lease_until = $2, updated_at = $3
		WHERE projection = $4 AND (lease_owner = '' OR lease_owner = $5 OR lease_until IS NULL OR lease_until < $6)`,
		owner, now.Add(ttl), now, projection, owner, now)
	if err != nil {
		return false, fmt.Errorf("shadow checkpoint: claim: %w", err)
	}
	return tag.RowsAffected() > 0, nil
}

func (s *ShadowCheckpoints) Release(ctx context.Context, projection, owner string) error {
	_, err := database.Conn(ctx, s.pool).Exec(ctx, `UPDATE shadow_projection_checkpoints
		SET lease_owner = '', lease_until = NULL, updated_at = now()
		WHERE projection = $1 AND lease_owner = $2`, projection, owner)
	if err != nil {
		return fmt.Errorf("shadow checkpoint: release: %w", err)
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
