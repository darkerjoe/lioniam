// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: 认证限流端口与 PostgreSQL 共享计数实现（M2）
// +----------------------------------------------------------------------
package security

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/darkerjoe/lioniam/platform/database"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Throttle 是认证安全限流端口。
type Throttle interface {
	Blocked(ctx context.Context, key string, now time.Time) (bool, error)
	RecordFailure(ctx context.Context, key string, now time.Time, window time.Duration, maxFailures int) (bool, error)
	Reset(ctx context.Context, key string) error
}

// PGThrottle 使用 PostgreSQL auth_throttles 实现共享限流。
type PGThrottle struct {
	pool *pgxpool.Pool
}

// NewPGThrottle 创建 PostgreSQL 限流存储。
func NewPGThrottle(pool *pgxpool.Pool) *PGThrottle {
	return &PGThrottle{pool: pool}
}

// Blocked 查询 key 当前是否处于封锁期。
func (t *PGThrottle) Blocked(ctx context.Context, key string, now time.Time) (bool, error) {
	var blockedUntil *time.Time
	err := database.Conn(ctx, t.pool).QueryRow(ctx, `SELECT blocked_until FROM auth_throttles WHERE key = $1`, key).Scan(&blockedUntil)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("security throttle: blocked: %w", err)
	}
	return blockedUntil != nil && blockedUntil.After(now), nil
}

// RecordFailure 记录一次失败；达到阈值后设置封锁窗口并返回是否已封锁。
func (t *PGThrottle) RecordFailure(ctx context.Context, key string, now time.Time, window time.Duration, maxFailures int) (bool, error) {
	if window <= 0 {
		window = 15 * time.Minute
	}
	if maxFailures <= 0 {
		maxFailures = 5
	}
	var blocked bool
	err := database.WithTx(ctx, t.pool, func(txCtx context.Context) error {
		conn := database.Conn(txCtx, t.pool)
		var windowStart time.Time
		var count int
		var blockedUntil *time.Time
		err := conn.QueryRow(txCtx, `SELECT window_started_at, count, blocked_until FROM auth_throttles
			WHERE key = $1 FOR UPDATE`, key).Scan(&windowStart, &count, &blockedUntil)
		if errors.Is(err, pgx.ErrNoRows) {
			count = 1
			windowStart = now
			if count >= maxFailures {
				until := now.Add(window)
				blockedUntil = &until
			}
			if _, err := conn.Exec(txCtx, `INSERT INTO auth_throttles (key, window_started_at, count, blocked_until, updated_at)
				VALUES ($1, $2, $3, $4, $5)`, key, windowStart, count, blockedUntil, now); err != nil {
				return fmt.Errorf("security throttle: insert: %w", err)
			}
			blocked = blockedUntil != nil && blockedUntil.After(now)
			return nil
		}
		if err != nil {
			return fmt.Errorf("security throttle: select: %w", err)
		}
		if blockedUntil != nil && blockedUntil.After(now) {
			blocked = true
			return nil
		}
		if windowStart.Add(window).Before(now) || (blockedUntil != nil && !blockedUntil.After(now)) {
			count = 1
			windowStart = now
			blockedUntil = nil
		} else {
			count++
		}
		if count >= maxFailures {
			until := now.Add(window)
			blockedUntil = &until
		} else {
			blockedUntil = nil
		}
		if _, err := conn.Exec(txCtx, `UPDATE auth_throttles SET window_started_at = $2, count = $3,
			blocked_until = $4, updated_at = $5 WHERE key = $1`, key, windowStart, count, blockedUntil, now); err != nil {
			return fmt.Errorf("security throttle: update: %w", err)
		}
		blocked = blockedUntil != nil && blockedUntil.After(now)
		return nil
	})
	return blocked, err
}

// Reset 清除 key 的失败计数。
func (t *PGThrottle) Reset(ctx context.Context, key string) error {
	if _, err := database.Conn(ctx, t.pool).Exec(ctx, `DELETE FROM auth_throttles WHERE key = $1`, key); err != nil {
		return fmt.Errorf("security throttle: reset: %w", err)
	}
	return nil
}
