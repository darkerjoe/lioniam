// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Reusable shadow-history run service for CLI and ops/admin
// +----------------------------------------------------------------------
package shadow

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"github.com/darkerjoe/liongo/core"
	"github.com/darkerjoe/liongo/ddd/infrastructure/eventstore"
	liongoprojection "github.com/darkerjoe/liongo/ddd/infrastructure/projection"
	applicationdomain "github.com/darkerjoe/lioniam/application/domain"
	appprojection "github.com/darkerjoe/lioniam/application/projection"
)

// OutboxSource is the read-only event stream snapshot used by shadow runs.
type OutboxSource interface {
	eventstore.Store
	LoadSnapshot(ctx context.Context) error
}

// ShadowStore is the persistent shadow history read/write interface.
type ShadowStore interface {
	appprojection.CurrentHistoryReader
	appprojection.HistoryRecorder
	Clear(ctx context.Context) error
}

// Options controls one shadow comparison run.
type Options struct {
	BatchSize   int
	Persist     bool
	ResetShadow bool
}

// Service runs an in-memory or persistent shadow comparison.
type Service struct {
	Outbox      OutboxSource
	Current     appprojection.CurrentHistoryReader
	Shadow      ShadowStore
	Checkpoints liongoprojection.CheckpointStore
	Metrics     core.Metrics
}

func NewService(outbox OutboxSource, current appprojection.CurrentHistoryReader, shadow ShadowStore, checkpoints liongoprojection.CheckpointStore, metrics ...core.Metrics) *Service {
	service := &Service{Outbox: outbox, Current: current, Shadow: shadow, Checkpoints: checkpoints}
	if len(metrics) > 0 {
		service.Metrics = metrics[0]
	}
	return service
}

func (s *Service) Run(ctx context.Context, options Options) (appprojection.ShadowReport, error) {
	started := time.Now()
	report, err := s.run(ctx, options)
	if s != nil && s.Metrics != nil {
		result := "ok"
		if err != nil {
			result = "error"
		}
		tags := map[string]string{
			"persistent": strconv.FormatBool(options.Persist), "result": result,
		}
		s.Metrics.Counter("lioniam_shadow_compare_runs_total", 1, tags)
		s.Metrics.Histogram("lioniam_shadow_compare_duration_seconds", time.Since(started).Seconds(), tags)
		if err != nil {
			s.Metrics.Counter("lioniam_shadow_compare_errors_total", 1, tags)
		} else {
			gaugeTags := map[string]string{"persistent": strconv.FormatBool(options.Persist)}
			s.Metrics.Gauge("lioniam_shadow_missing_events", float64(len(report.Missing)), gaugeTags)
			s.Metrics.Gauge("lioniam_shadow_extra_events", float64(len(report.Extra)), gaugeTags)
			s.Metrics.Gauge("lioniam_shadow_changed_events", float64(len(report.Changed)), gaugeTags)
			if report.HasDiff() {
				s.Metrics.Counter("lioniam_shadow_compare_differences_total", 1, gaugeTags)
			}
		}
	}
	return report, err
}

func (s *Service) run(ctx context.Context, options Options) (appprojection.ShadowReport, error) {
	if s == nil || s.Outbox == nil || s.Current == nil {
		return appprojection.ShadowReport{}, fmt.Errorf("shadow service: outbox and current history are required")
	}
	if options.BatchSize <= 0 {
		options.BatchSize = 100
	}
	if options.ResetShadow && !options.Persist {
		return appprojection.ShadowReport{}, fmt.Errorf("shadow service: reset_shadow requires persist")
	}
	if options.Persist && (s.Shadow == nil || s.Checkpoints == nil) {
		return appprojection.ShadowReport{}, fmt.Errorf("shadow service: persistent shadow store and checkpoint are required")
	}
	if err := s.Outbox.LoadSnapshot(ctx); err != nil {
		return appprojection.ShadowReport{}, err
	}
	var (
		shadowRecords []applicationdomain.EventHistoryRecord
		err           error
	)
	if options.Persist {
		if options.ResetShadow {
			if err := s.Shadow.Clear(ctx); err != nil {
				return appprojection.ShadowReport{}, err
			}
			if err := s.Checkpoints.Reset(ctx, appprojection.ShadowHistoryProjectionName); err != nil {
				return appprojection.ShadowReport{}, err
			}
		}
		if err := appprojection.RunPersistentShadowHistory(ctx, s.Outbox, s.Shadow, s.Checkpoints, options.BatchSize); err != nil {
			return appprojection.ShadowReport{}, err
		}
		shadowRecords, err = appprojection.ReadAllHistory(ctx, s.Shadow, options.BatchSize)
		if err != nil {
			return appprojection.ShadowReport{}, err
		}
	} else {
		shadowRecords, err = appprojection.RunShadowHistory(ctx, s.Outbox, options.BatchSize)
		if err != nil {
			return appprojection.ShadowReport{}, err
		}
	}
	return appprojection.CompareShadowHistory(ctx, s.Current, shadowRecords, options.BatchSize)
}
