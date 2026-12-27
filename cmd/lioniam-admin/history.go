// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: CLI commands for staged history read-model switch
// +----------------------------------------------------------------------
package main

import (
	"context"
	"flag"
	"fmt"

	applicationdomain "github.com/darkerjoe/lioniam/application/domain"
	historyswitch "github.com/darkerjoe/lioniam/application/historyswitch"
	applicationinfra "github.com/darkerjoe/lioniam/application/infra"
	applicationprojection "github.com/darkerjoe/lioniam/application/projection"
	"github.com/darkerjoe/lioniam/bootstrap"
	"github.com/darkerjoe/lioniam/platform/config"
)

type historyStore interface {
	ListAll(ctx context.Context, limit, offset int) ([]applicationdomain.EventHistoryRecord, int64, error)
	Record(ctx context.Context, record applicationdomain.EventHistoryRecord) error
}

func historyStoreForName(name string, app *bootstrap.Application) (historyStore, error) {
	switch name {
	case "legacy":
		return applicationinfra.NewEventHistoryStore(app.DB), nil
	case "shadow":
		return applicationinfra.NewShadowHistoryStore(app.DB), nil
	default:
		return nil, fmt.Errorf("unknown history store %q (must be legacy or shadow)", name)
	}
}

func historyBackfill(args []string) error {
	fs := flag.NewFlagSet("history-backfill", flag.ContinueOnError)
	from := fs.String("from", "legacy", "source history read model: legacy or shadow")
	to := fs.String("to", "shadow", "target history read model: legacy or shadow")
	batchSize := fs.Int("batch-size", 500, "page size")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *from == *to {
		return fmt.Errorf("history-backfill: source and target must differ")
	}
	return withCLIApp(func(ctx context.Context, app *bootstrap.Application, _ config.Config) error {
		source, err := historyStoreForName(*from, app)
		if err != nil {
			return err
		}
		target, err := historyStoreForName(*to, app)
		if err != nil {
			return err
		}
		count, err := historyswitch.Backfill(ctx, source, target, *batchSize)
		if err != nil {
			return err
		}
		fmt.Printf("history backfill: processed=%d from=%s to=%s\n", count, *from, *to)
		return nil
	})
}

func historyAlignCheckpoint(args []string) error {
	fs := flag.NewFlagSet("history-align-checkpoint", flag.ContinueOnError)
	target := fs.String("target", "shadow", "history read model to align: legacy or shadow")
	if err := fs.Parse(args); err != nil {
		return err
	}
	table := ""
	switch *target {
	case "legacy":
		table = applicationinfra.LegacyHistoryTable
	case "shadow":
		table = applicationinfra.ShadowHistoryTable
	default:
		return fmt.Errorf("unknown history target %q (must be legacy or shadow)", *target)
	}
	return withCLIApp(func(ctx context.Context, app *bootstrap.Application, _ config.Config) error {
		position, err := applicationinfra.NewShadowCheckpoints(app.DB).Align(ctx,
			applicationprojection.ShadowHistoryProjectionName, table)
		if err != nil {
			return err
		}
		fmt.Printf("history checkpoint aligned: target=%s position=%d projection=%s\n",
			*target, position, applicationprojection.ShadowHistoryProjectionName)
		return nil
	})
}
