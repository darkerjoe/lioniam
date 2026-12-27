// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM platform/database/migrate_test
// +----------------------------------------------------------------------
package database

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadMigrationsSortsAndRequiresDown(t *testing.T) {
	dir := t.TempDir()
	write := func(name string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte("SELECT 1;"), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	write("0002_second.up.sql")
	write("0002_second.down.sql")
	write("0001_first.up.sql")
	write("0001_first.down.sql")
	write("README.md")

	migrations, err := LoadMigrations(dir)
	if err != nil {
		t.Fatalf("LoadMigrations: %v", err)
	}
	if len(migrations) != 2 {
		t.Fatalf("got %d migrations, want 2", len(migrations))
	}
	if migrations[0].Version != 1 || migrations[1].Version != 2 {
		t.Fatalf("unexpected order: %+v", migrations)
	}
}

func TestLoadMigrationsRejectsMissingDown(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "0001_only.up.sql"), []byte("SELECT 1;"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := LoadMigrations(dir); err == nil {
		t.Fatal("expected missing down file error")
	}
}

func TestNormalizeVersion(t *testing.T) {
	got, err := NormalizeVersion("0007")
	if err != nil {
		t.Fatalf("NormalizeVersion: %v", err)
	}
	if got != 7 {
		t.Fatalf("version = %d, want 7", got)
	}
}
