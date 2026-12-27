// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Database pool and transaction coverage tests
// +----------------------------------------------------------------------
package database

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/darkerjoe/lioniam/platform/ids"
)

func TestOpenValidation(t *testing.T) {
	ctx := context.Background()
	if _, err := Open(ctx, "", Options{}); err == nil {
		t.Fatal("empty DSN must fail")
	}
	if _, err := Open(ctx, "postgres://%zz", Options{}); err == nil {
		t.Fatal("invalid DSN must fail")
	}
	if _, err := Open(ctx, "postgres://bad:bad@127.0.0.1:1/db?sslmode=disable", Options{ConnectTimeout: 500 * time.Millisecond}); err == nil {
		t.Fatal("unreachable database must fail")
	}
}

func TestOpenConfiguresPool(t *testing.T) {
	ctx := context.Background()
	dsn := os.Getenv("LIONIAM_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("LIONIAM_TEST_DB_DSN is not set")
	}
	pool, err := Open(ctx, dsn, Options{MaxConns: 3, MinConns: 1, ConnectTimeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	defer pool.Close()
	if pool.Config().MaxConns != 3 || pool.Config().MinConns != 1 {
		t.Fatalf("pool config max=%d min=%d", pool.Config().MaxConns, pool.Config().MinConns)
	}
}

func TestTxManagerAndWithTxCoverage(t *testing.T) {
	ctx := context.Background()
	dsn := os.Getenv("LIONIAM_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("LIONIAM_TEST_DB_DSN is not set")
	}
	pool, err := Open(ctx, dsn, Options{ConnectTimeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	defer pool.Close()

	var nilManager *TxManager
	if err := nilManager.WithTx(ctx, func(context.Context) error { return nil }); err == nil {
		t.Fatal("nil tx manager must fail")
	}
	if err := NewTxManager(nil).WithTx(ctx, func(context.Context) error { return nil }); err == nil {
		t.Fatal("tx manager without pool must fail")
	}
	if err := WithTx(ctx, nil, func(context.Context) error { return nil }); err == nil {
		t.Fatal("WithTx without pool must fail")
	}
	if _, ok := txFromContext(nil); ok {
		t.Fatal("nil context must not contain a transaction")
	}
	if _, ok := txFromContext(ctx); ok {
		t.Fatal("plain context must not contain a transaction")
	}

	insertUser := func(ctx context.Context, id, email string) error {
		_, err := Conn(ctx, pool).Exec(ctx, `INSERT INTO users (id, email, display_name, status)
			VALUES ($1::uuid, $2, 'Tx Coverage', 'active')`, id, email)
		return err
	}
	rollbackID, rollbackEmail := ids.MustNew(), "tx-rollback-"+ids.MustNew()+"@example.com"
	err = WithTx(ctx, pool, func(txCtx context.Context) error {
		if err := insertUser(txCtx, rollbackID, rollbackEmail); err != nil {
			return err
		}
		return errors.New("rollback")
	})
	if err == nil {
		t.Fatal("WithTx must return callback error")
	}
	var count int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM users WHERE id = $1::uuid`, rollbackID).Scan(&count); err != nil || count != 0 {
		t.Fatalf("rolled back user count = %d, %v", count, err)
	}

	outerID, outerEmail := ids.MustNew(), "tx-outer-"+ids.MustNew()+"@example.com"
	innerID, innerEmail := ids.MustNew(), "tx-inner-"+ids.MustNew()+"@example.com"
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM users WHERE id IN ($1::uuid, $2::uuid)`, outerID, innerID)
	})
	err = NewTxManager(pool).WithTx(ctx, func(outerCtx context.Context) error {
		if err := insertUser(outerCtx, outerID, outerEmail); err != nil {
			return err
		}
		return WithTx(outerCtx, pool, func(innerCtx context.Context) error {
			if _, ok := txFromContext(innerCtx); !ok {
				t.Fatal("nested transaction context lost tx")
			}
			if Conn(innerCtx, pool) == nil {
				t.Fatal("Conn returned nil for transaction")
			}
			return insertUser(innerCtx, innerID, innerEmail)
		})
	})
	if err != nil {
		t.Fatalf("nested WithTx: %v", err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM users WHERE id IN ($1::uuid, $2::uuid)`, outerID, innerID).Scan(&count); err != nil || count != 2 {
		t.Fatalf("committed user count = %d, %v", count, err)
	}

	panicID, panicEmail := ids.MustNew(), "tx-panic-"+ids.MustNew()+"@example.com"
	func() {
		defer func() {
			if recovered := recover(); recovered == nil {
				t.Fatal("expected panic to propagate")
			}
		}()
		_ = WithTx(ctx, pool, func(txCtx context.Context) error {
			if err := insertUser(txCtx, panicID, panicEmail); err != nil {
				return err
			}
			panic("tx panic")
		})
	}()
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM users WHERE id = $1::uuid`, panicID).Scan(&count); err != nil || count != 0 {
		t.Fatalf("panicked transaction user count = %d, %v", count, err)
	}
}
