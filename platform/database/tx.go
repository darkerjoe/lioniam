// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: 事务上下文与连接选择
// +----------------------------------------------------------------------
package database

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// DBTX 是 pgxpool 与 pgx.Tx 的公共查询接口。
type DBTX interface {
	Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// TxManager 是事务执行的适配器，便于 service 层依赖接口而非 pgx 具体类型。
type TxManager struct {
	Pool *pgxpool.Pool
}

// NewTxManager 创建事务管理器。
func NewTxManager(pool *pgxpool.Pool) *TxManager {
	return &TxManager{Pool: pool}
}

// WithTx 在事务中执行 fn。
func (m *TxManager) WithTx(ctx context.Context, fn func(context.Context) error) error {
	if m == nil {
		return fmt.Errorf("database: tx manager is nil")
	}
	return WithTx(ctx, m.Pool, fn)
}

type txContextKey struct{}

// WithTx 在事务上下文中执行 fn。已处于事务中时直接复用当前事务。
func WithTx(ctx context.Context, pool *pgxpool.Pool, fn func(context.Context) error) (err error) {
	if pool == nil {
		return fmt.Errorf("database: pool is nil")
	}
	if _, ok := txFromContext(ctx); ok {
		return fn(ctx)
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("database: begin: %w", err)
	}
	defer func() {
		if rec := recover(); rec != nil {
			_ = tx.Rollback(context.Background())
			panic(rec)
		}
	}()
	txCtx := context.WithValue(ctx, txContextKey{}, tx)
	if err := fn(txCtx); err != nil {
		_ = tx.Rollback(context.Background())
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("database: commit: %w", err)
	}
	return nil
}

// Conn 返回当前事务（若存在）或连接池。
func Conn(ctx context.Context, pool *pgxpool.Pool) DBTX {
	if tx, ok := txFromContext(ctx); ok {
		return tx
	}
	return pool
}

func txFromContext(ctx context.Context) (pgx.Tx, bool) {
	if ctx == nil {
		return nil, false
	}
	tx, ok := ctx.Value(txContextKey{}).(pgx.Tx)
	return tx, ok
}
