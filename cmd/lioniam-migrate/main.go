// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: 数据库迁移 CLI
// +----------------------------------------------------------------------
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/darkerjoe/lioniam/platform/config"
	"github.com/darkerjoe/lioniam/platform/database"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "lioniam-migrate:", err)
		os.Exit(1)
	}
}

func run() error {
	action := flag.String("action", "up", "migration action: up or down")
	dir := flag.String("dir", database.DefaultMigrationDir(), "migration directory")
	dsn := flag.String("dsn", "", "PostgreSQL DSN (default from LIONIAM_DB_DSN)")
	flag.Parse()

	if *dsn == "" {
		cfg, err := config.Load()
		if err != nil {
			return err
		}
		*dsn = cfg.DBDSN
	}
	if *dsn == "" {
		return fmt.Errorf("database DSN is required")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	pool, err := database.Open(ctx, *dsn, database.Options{ConnectTimeout: 5 * time.Second})
	if err != nil {
		return err
	}
	defer pool.Close()

	switch *action {
	case "up":
		applied, err := database.MigrateUp(ctx, pool, *dir)
		if err != nil {
			return err
		}
		fmt.Printf("applied %d migration(s)\n", len(applied))
		for _, migration := range applied {
			fmt.Printf("  + %04d_%s\n", migration.Version, migration.Name)
		}
		return nil
	case "down":
		rolledBack, err := database.MigrateDown(ctx, pool, *dir)
		if err != nil {
			return err
		}
		fmt.Printf("rolled back %d migration(s)\n", len(rolledBack))
		for _, migration := range rolledBack {
			fmt.Printf("  - %04d_%s\n", migration.Version, migration.Name)
		}
		return nil
	default:
		return fmt.Errorf("unsupported action %q", *action)
	}
}
