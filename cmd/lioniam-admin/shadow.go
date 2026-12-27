// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: CLI shadow history comparison command
// +----------------------------------------------------------------------
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"

	applicationdomain "github.com/darkerjoe/lioniam/application/domain"
	applicationinfra "github.com/darkerjoe/lioniam/application/infra"
	"github.com/darkerjoe/lioniam/application/projection"
	auditinfra "github.com/darkerjoe/lioniam/audit/infra"
	"github.com/darkerjoe/lioniam/bootstrap"
	"github.com/darkerjoe/lioniam/platform/config"
)

func shadowHistory(args []string) error {
	fs := flag.NewFlagSet("shadow-history", flag.ContinueOnError)
	batchSize := fs.Int("batch-size", 100, "projector/current-history page size")
	asJSON := fs.Bool("json", false, "print JSON report")
	failOnDiff := fs.Bool("fail-on-diff", true, "return non-zero when differences exist")
	persist := fs.Bool("persist", false, "use persistent shadow table and checkpoint")
	resetShadow := fs.Bool("reset-shadow", false, "clear persistent shadow state before running (requires -persist)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *resetShadow && !*persist {
		return fmt.Errorf("-reset-shadow requires -persist")
	}
	return withCLIApp(func(ctx context.Context, app *bootstrap.Application, _ config.Config) error {
		if app.DB == nil {
			return fmt.Errorf("database is required for shadow-history")
		}
		outboxStore := auditinfra.NewOutboxEventStore(app.DB)
		if err := outboxStore.LoadSnapshot(ctx); err != nil {
			return err
		}
		var (
			shadow []applicationdomain.EventHistoryRecord
			err    error
		)
		if *persist {
			shadowStore := applicationinfra.NewShadowHistoryStore(app.DB)
			checkpoints := applicationinfra.NewShadowCheckpoints(app.DB)
			if *resetShadow {
				if err := shadowStore.Clear(ctx); err != nil {
					return err
				}
				if err := checkpoints.Reset(ctx, projection.ShadowHistoryProjectionName); err != nil {
					return err
				}
			}
			if err := projection.RunPersistentShadowHistory(ctx, outboxStore, shadowStore, checkpoints, *batchSize); err != nil {
				return err
			}
			shadow, err = projection.ReadAllHistory(ctx, shadowStore, *batchSize)
			if err != nil {
				return err
			}
		} else {
			shadow, err = projection.RunShadowHistory(ctx, outboxStore, *batchSize)
			if err != nil {
				return err
			}
		}
		report, err := projection.CompareShadowHistory(ctx, applicationinfra.NewEventHistoryStore(app.DB), shadow, *batchSize)
		if err != nil {
			return err
		}
		if *asJSON {
			encoder := json.NewEncoder(os.Stdout)
			encoder.SetIndent("", "  ")
			if err := encoder.Encode(report); err != nil {
				return err
			}
		} else {
			fmt.Printf("shadow_events=%d current_events=%d missing=%d extra=%d changed=%d\n",
				report.ShadowEvents, report.CurrentEvents, len(report.Missing), len(report.Extra), len(report.Changed))
			for _, id := range report.Missing {
				fmt.Printf("missing\t%s\n", id)
			}
			for _, id := range report.Extra {
				fmt.Printf("extra\t%s\n", id)
			}
			for _, item := range report.Changed {
				fmt.Printf("changed\t%s\t%s\n", item.EventID, joinFields(item.Fields))
			}
		}
		if *failOnDiff && report.HasDiff() {
			return fmt.Errorf("shadow history differs: missing=%d extra=%d changed=%d",
				len(report.Missing), len(report.Extra), len(report.Changed))
		}
		return nil
	})
}

func joinFields(fields []string) string {
	result := ""
	for index, field := range fields {
		if index > 0 {
			result += ","
		}
		result += field
	}
	return result
}
