// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM audit/service/worker_test
// +----------------------------------------------------------------------
package service

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/darkerjoe/lioniam/audit/domain"
)

type fakeOutbox struct {
	events    []domain.OutboxEvent
	published []string
	failed    []string
}

func (f *fakeOutbox) ClaimPending(context.Context, string, int, time.Duration) ([]domain.OutboxEvent, error) {
	return f.events, nil
}

func (f *fakeOutbox) FetchPending(context.Context, int) ([]domain.OutboxEvent, error) {
	return f.events, nil
}

func (f *fakeOutbox) MarkPublished(_ context.Context, id, _ string) error {
	f.published = append(f.published, id)
	return nil
}

func (f *fakeOutbox) MarkFailed(_ context.Context, id, _ string, _ error) error {
	f.failed = append(f.failed, id)
	return nil
}

func (f *fakeOutbox) CleanupPublished(_ context.Context, _ time.Time) (int64, error) {
	return 0, nil
}

func TestWorkerProcessOnceSuccessAndFailure(t *testing.T) {
	repo := &fakeOutbox{events: []domain.OutboxEvent{{ID: "ok"}, {ID: "bad"}}}
	worker := &Worker{
		Repository: repo,
		WorkerID:   "test-worker",
		Handler: func(_ context.Context, event domain.OutboxEvent) error {
			if event.ID == "bad" {
				return errors.New("boom")
			}
			return nil
		},
	}
	if handled := worker.ProcessOnce(context.Background()); handled != 1 {
		t.Fatalf("handled = %d, want 1", handled)
	}
	if len(repo.published) != 1 || repo.published[0] != "ok" {
		t.Fatalf("published = %v", repo.published)
	}
	if len(repo.failed) != 1 || repo.failed[0] != "bad" {
		t.Fatalf("failed = %v", repo.failed)
	}
}
