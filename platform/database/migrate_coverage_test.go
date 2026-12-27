// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Migration loader and apply/rollback coverage tests
// +----------------------------------------------------------------------
package database

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/darkerjoe/lioniam/platform/ids"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestMigrationLoaderValidation(t *testing.T) {
	if DefaultMigrationDir() != filepath.Join("ops", "migrations", "postgres") {
		t.Fatalf("DefaultMigrationDir = %q", DefaultMigrationDir())
	}
	if version, err := NormalizeVersion(" 00023 "); err != nil || version != 23 {
		t.Fatalf("NormalizeVersion = %d, %v", version, err)
	}
	for _, raw := range []string{"", "0", "0000", "abc"} {
		if _, err := NormalizeVersion(raw); err == nil {
			t.Fatalf("NormalizeVersion(%q) must fail", raw)
		}
	}
	if _, err := LoadMigrations(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("missing migration directory must fail")
	}
	dir := t.TempDir()
	write := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	write("000_bad.up.sql", "CREATE TABLE bad();")
	if _, err := LoadMigrations(dir); err == nil {
		t.Fatal("zero migration version must fail")
	}
	dir = t.TempDir()
	write("001_first.up.sql", "CREATE TABLE first();")
	write("001_first.down.sql", "DROP TABLE first;")
	write("002_double.up.sql", "CREATE TABLE double();")
	if _, err := LoadMigrations(dir); err == nil {
		t.Fatal("missing down file must fail")
	}
	write("002_double.down.sql", "DROP TABLE double;")
	dir = t.TempDir()
	write("001_first.up.sql", "")
	write("001_first.down.sql", "")
	write("001_duplicate.up.sql", "")
	write("001_duplicate.down.sql", "")
	if _, err := LoadMigrations(dir); err == nil {
		t.Fatal("duplicate versions must fail")
	}
	dir = t.TempDir()
	write("002_second.up.sql", "")
	write("002_second.down.sql", "")
	write("001_first.up.sql", "")
	write("001_first.down.sql", "")
	write("003_ignored.txt", "")
	migrations, err := LoadMigrations(dir)
	if err != nil || len(migrations) != 2 || migrations[0].Version != 1 || migrations[1].Version != 2 {
		t.Fatalf("LoadMigrations = %+v, %v", migrations, err)
	}
}

func TestMigrateRequiresPoolAndValidDirectory(t *testing.T) {
	ctx := context.Background()
	if _, err := MigrateUp(ctx, nil, "."); err == nil {
		t.Fatal("MigrateUp without pool must fail")
	}
	if _, err := MigrateDown(ctx, nil, "."); err == nil {
		t.Fatal("MigrateDown without pool must fail")
	}
	dsn := os.Getenv("LIONIAM_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("LIONIAM_TEST_DB_DSN is not set")
	}
	pool, err := Open(ctx, dsn, Options{ConnectTimeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	defer pool.Close()
	missing := filepath.Join(t.TempDir(), "missing")
	if _, err := MigrateUp(ctx, pool, missing); err == nil {
		t.Fatal("MigrateUp with missing directory must fail")
	}
	if _, err := MigrateDown(ctx, pool, missing); err == nil {
		t.Fatal("MigrateDown with missing directory must fail")
	}
}

func TestMigrateUpDownInIsolatedSchema(t *testing.T) {
	dsn := os.Getenv("LIONIAM_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("LIONIAM_TEST_DB_DSN is not set")
	}
	ctx := context.Background()
	base, err := Open(ctx, dsn, Options{ConnectTimeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	defer base.Close()
	schema := "migration_coverage_" + strings.ReplaceAll(ids.MustNew(), "-", "")
	if _, err := base.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatalf("create schema: %v", err)
	}
	t.Cleanup(func() {
		_, _ = base.Exec(context.Background(), "DROP SCHEMA "+schema+" CASCADE")
	})
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatalf("parse dsn: %v", err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema + ",public"
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatalf("open schema pool: %v", err)
	}
	defer pool.Close()
	dir := filepath.Join("..", "..", "ops", "migrations", "postgres")
	applied, err := MigrateUp(ctx, pool, dir)
	if err != nil || len(applied) == 0 {
		t.Fatalf("MigrateUp applied=%d err=%v", len(applied), err)
	}
	if appliedAgain, err := MigrateUp(ctx, pool, dir); err != nil || len(appliedAgain) != 0 {
		t.Fatalf("second MigrateUp applied=%d err=%v", len(appliedAgain), err)
	}
	rolledBack, err := MigrateDown(ctx, pool, dir)
	if err != nil || len(rolledBack) != len(applied) {
		t.Fatalf("MigrateDown rolled back=%d err=%v", len(rolledBack), err)
	}
	if rolledAgain, err := MigrateDown(ctx, pool, dir); err != nil || len(rolledAgain) != 0 {
		t.Fatalf("second MigrateDown rolled back=%d err=%v", len(rolledAgain), err)
	}
	applied, err = MigrateUp(ctx, pool, dir)
	if err != nil || len(applied) == 0 {
		t.Fatalf("Reapply MigrateUp applied=%d err=%v", len(applied), err)
	}
}
