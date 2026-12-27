// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Shadow history checkpoint coverage tests
// +----------------------------------------------------------------------
package infra

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	liongoprojection "github.com/darkerjoe/liongo/ddd/infrastructure/projection"
	"github.com/darkerjoe/lioniam/application/domain"
	"github.com/darkerjoe/lioniam/platform/database"
	"github.com/darkerjoe/lioniam/platform/ids"
)

func TestShadowCheckpointStoreCoverage(t *testing.T) {
	ctx := context.Background()
	pool := openApplicationCoveragePool(t, ctx)
	projection := "coverage-" + ids.MustNew()
	t.Cleanup(func() {
		_, _ = database.Conn(context.Background(), pool).Exec(context.Background(),
			`DELETE FROM shadow_projection_checkpoints WHERE projection = $1`, projection)
	})
	store := NewShadowCheckpoints(pool)
	if position, err := store.Load(ctx, projection); err != nil || position != 0 {
		t.Fatalf("initial checkpoint = %d, %v", position, err)
	}
	if err := store.Save(ctx, nil, projection, -1, ""); !errors.Is(err, liongoprojection.ErrInvalidPosition) {
		t.Fatalf("negative position err = %v", err)
	}
	if err := store.Save(ctx, nil, projection, 5, ""); err != nil {
		t.Fatalf("save checkpoint: %v", err)
	}
	if err := store.Save(ctx, nil, projection, 3, ""); err != nil {
		t.Fatalf("save smaller checkpoint: %v", err)
	}
	if position, err := store.Load(ctx, projection); err != nil || position != 5 {
		t.Fatalf("monotonic checkpoint = %d, %v", position, err)
	}
	if err := store.Save(ctx, nil, projection, 9, "owner-without-lease"); !errors.Is(err, liongoprojection.ErrLeaseLost) {
		t.Fatalf("save without lease err = %v", err)
	}
	if _, err := store.Claim(ctx, projection, "", time.Minute); !errors.Is(err, liongoprojection.ErrInvalidLease) {
		t.Fatalf("claim without owner err = %v", err)
	}
	if _, err := store.Claim(ctx, projection, "owner", 0); !errors.Is(err, liongoprojection.ErrInvalidLease) {
		t.Fatalf("claim without ttl err = %v", err)
	}
	claimed, err := store.Claim(ctx, projection, "owner", time.Minute)
	if err != nil || !claimed {
		t.Fatalf("claim checkpoint = %v, %v", claimed, err)
	}
	claimed, err = store.Claim(ctx, projection, "owner", time.Minute)
	if err != nil || !claimed {
		t.Fatalf("renew claim = %v, %v", claimed, err)
	}
	claimed, err = store.Claim(ctx, projection, "other-owner", time.Minute)
	if err != nil || claimed {
		t.Fatalf("competing claim = %v, %v", claimed, err)
	}
	if err := store.Save(ctx, nil, projection, 7, "owner"); err != nil {
		t.Fatalf("save with lease: %v", err)
	}
	if err := store.Save(ctx, nil, projection, 8, "other-owner"); !errors.Is(err, liongoprojection.ErrLeaseLost) {
		t.Fatalf("save with wrong owner err = %v", err)
	}
	if position, err := store.Load(ctx, projection); err != nil || position != 7 {
		t.Fatalf("leased checkpoint = %d, %v", position, err)
	}
	if err := store.Release(ctx, projection, "other-owner"); err != nil {
		t.Fatalf("release wrong owner: %v", err)
	}
	if err := store.Release(ctx, projection, "owner"); err != nil {
		t.Fatalf("release owner: %v", err)
	}
	claimed, err = store.Claim(ctx, projection, "other-owner", time.Minute)
	if err != nil || !claimed {
		t.Fatalf("claim after release = %v, %v", claimed, err)
	}
	if err := store.Reset(ctx, projection); err != nil {
		t.Fatalf("reset checkpoint: %v", err)
	}
	if position, err := store.Load(ctx, projection); err != nil || position != 0 {
		t.Fatalf("reset checkpoint = %d, %v", position, err)
	}
	if err := store.Rewind(ctx, projection, -1); !errors.Is(err, liongoprojection.ErrInvalidPosition) {
		t.Fatalf("negative rewind err = %v", err)
	}
	if _, err := store.Align(ctx, projection, "invalid-table"); err == nil {
		t.Fatal("align with invalid target must fail")
	}
	if _, err := store.Align(ctx, projection, LegacyHistoryTable); err != nil {
		t.Fatalf("align legacy history: %v", err)
	}
	if _, err := store.Align(ctx, projection, ShadowHistoryTable); err != nil {
		t.Fatalf("align shadow history: %v", err)
	}
}

func TestShadowHistoryStoreAndReadinessCoverage(t *testing.T) {
	ctx := context.Background()
	pool := openApplicationCoveragePool(t, ctx)
	now := time.Now().UTC().Truncate(time.Second)
	legacy := NewEventHistoryStore(pool)
	event := domain.EventHistoryRecord{
		EventID: ids.MustNew(), AggregateType: "application", AggregateID: ids.MustNew(),
		EventType: "ApplicationCreated", Payload: []byte(`{}`), OccurredAt: now,
	}
	if err := legacy.Record(ctx, event); err != nil {
		t.Fatalf("record legacy event: %v", err)
	}
	if err := ValidateShadowHistoryReady(ctx, nil); err == nil || !strings.Contains(err.Error(), "database") {
		t.Fatalf("nil pool readiness err = %v", err)
	}
	_ = ValidateShadowHistoryReady(ctx, pool)
	shadow := NewShadowHistoryStore(pool)
	if deleted, err := shadow.Cleanup(ctx, time.Unix(0, 0).UTC()); err != nil || deleted != 0 {
		t.Fatalf("cleanup old shadow events = %d, %v", deleted, err)
	}
	if records, total, err := shadow.ListAll(ctx, 0, -1); err != nil || total < int64(len(records)) {
		t.Fatalf("list shadow events total=%d len=%d err=%v", total, len(records), err)
	}
	if _, err := legacy.FindByID(ctx, event.EventID); err != nil {
		t.Fatalf("read legacy event: %v", err)
	}
}
