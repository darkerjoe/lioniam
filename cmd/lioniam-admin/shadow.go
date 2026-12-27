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

	applicationinfra "github.com/darkerjoe/lioniam/application/infra"
	shadowservice "github.com/darkerjoe/lioniam/application/shadow"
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
		service := shadowservice.NewService(
			auditinfra.NewOutboxEventStore(app.DB),
			applicationinfra.NewEventHistoryStore(app.DB),
			applicationinfra.NewShadowHistoryStore(app.DB),
			applicationinfra.NewShadowCheckpoints(app.DB),
			app.Metrics,
		)
		report, err := service.Run(ctx, shadowservice.Options{
			BatchSize: *batchSize, Persist: *persist, ResetShadow: *resetShadow,
		})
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
