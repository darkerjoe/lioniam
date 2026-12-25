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
	"fmt"
	"log/slog"
	"os"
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
	WorkerID   string
	Lease      time.Duration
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
	workerID := w.WorkerID
	if workerID == "" {
		workerID = fmt.Sprintf("worker-%d-%d", os.Getpid(), time.Now().UnixNano())
	}
	lease := w.Lease
	if lease <= 0 {
		lease = 2 * time.Minute
	}
	events, err := w.Repository.ClaimPending(ctx, workerID, w.BatchSize, lease)
	if err != nil {
		if w.Logger != nil {
			w.Logger.Error("outbox: claim failed", "worker_id", workerID, "err", err)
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
				w.Logger.Error("outbox: event failed", "event_id", event.ID, "event_type", event.EventType, "worker_id", workerID, "err", handleErr)
			}
			_ = w.Repository.MarkFailed(ctx, event.ID, workerID, handleErr)
			continue
		}
		if err := w.Repository.MarkPublished(ctx, event.ID, workerID); err != nil {
			if w.Logger != nil {
				w.Logger.Error("outbox: mark published failed", "event_id", event.ID, "worker_id", workerID, "err", err)
			}
			continue
		}
		handled++
	}
	return handled
}
