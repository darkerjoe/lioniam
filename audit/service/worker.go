// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Outbox 轮询 Worker 骨架
// +----------------------------------------------------------------------
package service

import (
	"context"
	"log/slog"
	"time"

	"github.com/darkerjoe/lioniam/audit/domain"
)

// EventHandler 处理一条 Outbox 事件。
type EventHandler func(ctx context.Context, event domain.OutboxEvent) error

// Worker 周期性拉取并投递 Outbox 事件。
type Worker struct {
	Repository domain.OutboxRepository
	Handler    EventHandler
	Logger     *slog.Logger
	Interval   time.Duration
	BatchSize  int
}

// Run 启动轮询；ctx 取消后返回。
func (w *Worker) Run(ctx context.Context) error {
	if w == nil || w.Repository == nil {
		return nil
	}
	interval := w.Interval
	if interval <= 0 {
		interval = time.Second
	}
	w.ProcessOnce(ctx)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			w.ProcessOnce(ctx)
		}
	}
}

// ProcessOnce 执行一次拉取与投递，返回处理的事件数。
func (w *Worker) ProcessOnce(ctx context.Context) int {
	if w == nil || w.Repository == nil {
		return 0
	}
	events, err := w.Repository.FetchPending(ctx, w.BatchSize)
	if err != nil {
		if w.Logger != nil {
			w.Logger.Error("outbox: fetch failed", "err", err)
		}
		return 0
	}
	handled := 0
	for _, event := range events {
		if ctx.Err() != nil {
			return handled
		}
		var handleErr error
		if w.Handler != nil {
			handleErr = w.Handler(ctx, event)
		}
		if handleErr != nil {
			if w.Logger != nil {
				w.Logger.Error("outbox: event failed", "event_id", event.ID, "event_type", event.EventType, "err", handleErr)
			}
			_ = w.Repository.MarkFailed(ctx, event.ID, handleErr)
			continue
		}
		if err := w.Repository.MarkPublished(ctx, event.ID); err != nil {
			if w.Logger != nil {
				w.Logger.Error("outbox: mark published failed", "event_id", event.ID, "err", err)
			}
			continue
		}
		handled++
	}
	return handled
}
