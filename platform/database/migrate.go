// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: 版本化 SQL 迁移执行器（PostgreSQL）
// +----------------------------------------------------------------------
package database

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var migrationFilePattern = regexp.MustCompile(`^(\d+)_(.+)\.up\.sql$`)

const migrationLockKey int64 = 0x4c49414d

// Migration 描述一个版本化迁移。
type Migration struct {
	Version  int64
	Name     string
	UpFile   string
	DownFile string
}

// LoadMigrations 读取目录下的 up/down SQL 并校验版本唯一性。
func LoadMigrations(dir string) ([]Migration, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("migrate: read dir: %w", err)
	}
	byVersion := make(map[int64]Migration)
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		match := migrationFilePattern.FindStringSubmatch(entry.Name())
		if match == nil {
			continue
		}
		version, err := strconv.ParseInt(match[1], 10, 64)
		if err != nil || version <= 0 {
			return nil, fmt.Errorf("migrate: invalid version in %q", entry.Name())
		}
		name := match[2]
		if _, exists := byVersion[version]; exists {
			return nil, fmt.Errorf("migrate: duplicate version %d", version)
		}
		down := filepath.Join(dir, fmt.Sprintf("%s_%s.down.sql", match[1], name))
		if _, err := os.Stat(down); err != nil {
			return nil, fmt.Errorf("migrate: missing down file for %q: %w", entry.Name(), err)
		}
		byVersion[version] = Migration{
			Version:  version,
			Name:     name,
			UpFile:   filepath.Join(dir, entry.Name()),
			DownFile: down,
		}
	}
	migrations := make([]Migration, 0, len(byVersion))
	for _, migration := range byVersion {
		migrations = append(migrations, migration)
	}
	sort.Slice(migrations, func(i, j int) bool { return migrations[i].Version < migrations[j].Version })
	return migrations, nil
}

// MigrateUp 按版本顺序执行尚未应用的迁移。返回已应用的迁移。
func MigrateUp(ctx context.Context, pool *pgxpool.Pool, dir string) ([]Migration, error) {
	if pool == nil {
		return nil, fmt.Errorf("migrate: pool is required")
	}
	migrations, err := LoadMigrations(dir)
	if err != nil {
		return nil, err
	}
	conn, err := pool.Acquire(ctx)
	if err != nil {
		return nil, fmt.Errorf("migrate: acquire connection: %w", err)
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, "SELECT pg_advisory_lock($1)", migrationLockKey); err != nil {
		return nil, fmt.Errorf("migrate: lock: %w", err)
	}
	defer func() { _, _ = conn.Exec(context.Background(), "SELECT pg_advisory_unlock($1)", migrationLockKey) }()

	if _, err := conn.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version BIGINT PRIMARY KEY,
		name TEXT NOT NULL,
		applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
	)`); err != nil {
		return nil, fmt.Errorf("migrate: ensure schema_migrations: %w", err)
	}
	applied := make(map[int64]bool)
	rows, err := conn.Query(ctx, "SELECT version FROM schema_migrations")
	if err != nil {
		return nil, fmt.Errorf("migrate: query applied versions: %w", err)
	}
	for rows.Next() {
		var version int64
		if err := rows.Scan(&version); err != nil {
			rows.Close()
			return nil, fmt.Errorf("migrate: scan applied version: %w", err)
		}
		applied[version] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("migrate: iterate applied versions: %w", err)
	}

	var appliedNow []Migration
	for _, migration := range migrations {
		if applied[migration.Version] {
			continue
		}
		sqlBytes, err := os.ReadFile(migration.UpFile)
		if err != nil {
			return nil, fmt.Errorf("migrate: read %s: %w", migration.UpFile, err)
		}
		tx, err := conn.Begin(ctx)
		if err != nil {
			return nil, fmt.Errorf("migrate: begin %d: %w", migration.Version, err)
		}
		if _, err := tx.Exec(ctx, string(sqlBytes), pgx.QueryExecModeSimpleProtocol); err != nil {
			_ = tx.Rollback(ctx)
			return nil, fmt.Errorf("migrate: apply %s: %w", migration.UpFile, err)
		}
		if _, err := tx.Exec(ctx, "INSERT INTO schema_migrations(version, name) VALUES ($1, $2)", migration.Version, migration.Name); err != nil {
			_ = tx.Rollback(ctx)
			return nil, fmt.Errorf("migrate: record %d: %w", migration.Version, err)
		}
		if err := tx.Commit(ctx); err != nil {
			return nil, fmt.Errorf("migrate: commit %d: %w", migration.Version, err)
		}
		appliedNow = append(appliedNow, migration)
	}
	return appliedNow, nil
}

// MigrateDown 按版本逆序回滚已应用的迁移（默认仅用于非生产/测试环境）。
func MigrateDown(ctx context.Context, pool *pgxpool.Pool, dir string) ([]Migration, error) {
	if pool == nil {
		return nil, fmt.Errorf("migrate: pool is required")
	}
	migrations, err := LoadMigrations(dir)
	if err != nil {
		return nil, err
	}
	byVersion := make(map[int64]Migration, len(migrations))
	for _, migration := range migrations {
		byVersion[migration.Version] = migration
	}
	conn, err := pool.Acquire(ctx)
	if err != nil {
		return nil, fmt.Errorf("migrate: acquire connection: %w", err)
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, "SELECT pg_advisory_lock($1)", migrationLockKey); err != nil {
		return nil, fmt.Errorf("migrate: lock: %w", err)
	}
	defer func() { _, _ = conn.Exec(context.Background(), "SELECT pg_advisory_unlock($1)", migrationLockKey) }()

	rows, err := conn.Query(ctx, "SELECT version FROM schema_migrations ORDER BY version DESC")
	if err != nil {
		return nil, fmt.Errorf("migrate: query applied versions: %w", err)
	}
	var applied []int64
	for rows.Next() {
		var version int64
		if err := rows.Scan(&version); err != nil {
			rows.Close()
			return nil, fmt.Errorf("migrate: scan applied version: %w", err)
		}
		applied = append(applied, version)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("migrate: iterate applied versions: %w", err)
	}
	var rolledBack []Migration
	for _, version := range applied {
		migration, ok := byVersion[version]
		if !ok {
			return nil, fmt.Errorf("migrate: no migration file for applied version %d", version)
		}
		sqlBytes, err := os.ReadFile(migration.DownFile)
		if err != nil {
			return nil, fmt.Errorf("migrate: read %s: %w", migration.DownFile, err)
		}
		tx, err := conn.Begin(ctx)
		if err != nil {
			return nil, fmt.Errorf("migrate: begin %d: %w", version, err)
		}
		if _, err := tx.Exec(ctx, string(sqlBytes), pgx.QueryExecModeSimpleProtocol); err != nil {
			_ = tx.Rollback(ctx)
			return nil, fmt.Errorf("migrate: rollback %s: %w", migration.DownFile, err)
		}
		if _, err := tx.Exec(ctx, "DELETE FROM schema_migrations WHERE version = $1", version); err != nil {
			_ = tx.Rollback(ctx)
			return nil, fmt.Errorf("migrate: remove %d: %w", version, err)
		}
		if err := tx.Commit(ctx); err != nil {
			return nil, fmt.Errorf("migrate: commit rollback %d: %w", version, err)
		}
		rolledBack = append(rolledBack, migration)
	}
	return rolledBack, nil
}

// DefaultMigrationDir 返回仓库默认迁移目录（相对当前工作目录）。
func DefaultMigrationDir() string {
	return filepath.Join("ops", "migrations", "postgres")
}

// NormalizeVersion 把迁移文件名中的版本号字符串转为整数，便于测试/诊断。
func NormalizeVersion(raw string) (int64, error) {
	trimmed := strings.TrimLeft(strings.TrimSpace(raw), "0")
	if trimmed == "" {
		return 0, fmt.Errorf("migrate: empty version")
	}
	return strconv.ParseInt(trimmed, 10, 64)
}
