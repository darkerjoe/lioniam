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
}

func NewService(outbox OutboxSource, current appprojection.CurrentHistoryReader, shadow ShadowStore, checkpoints liongoprojection.CheckpointStore) *Service {
	return &Service{Outbox: outbox, Current: current, Shadow: shadow, Checkpoints: checkpoints}
}

func (s *Service) Run(ctx context.Context, options Options) (appprojection.ShadowReport, error) {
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
