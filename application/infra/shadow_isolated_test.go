// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Isolated shadow history and metrics collector coverage tests
// +----------------------------------------------------------------------
package infra

import (
	"context"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/darkerjoe/liongo/core"
	"github.com/darkerjoe/lioniam/application/domain"
	"github.com/darkerjoe/lioniam/platform/database"
	"github.com/darkerjoe/lioniam/platform/ids"
	"github.com/jackc/pgx/v5/pgxpool"
)

type applicationInfraMetrics struct {
	gauges map[string]float64
}

func (m *applicationInfraMetrics) Counter(string, int64, map[string]string) {}
func (m *applicationInfraMetrics) Histogram(string, float64, map[string]string) {
}
func (m *applicationInfraMetrics) Gauge(name string, value float64, _ map[string]string) {
	if m.gauges == nil {
		m.gauges = make(map[string]float64)
	}
	m.gauges[name] = value
}

func openApplicationIsolatedPool(t *testing.T, ctx context.Context) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv("LIONIAM_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("LIONIAM_TEST_DB_DSN is not set")
	}
	base, err := database.Open(ctx, dsn, database.Options{ConnectTimeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("open base database: %v", err)
	}
	t.Cleanup(base.Close)
	schema := "application_shadow_" + strings.ReplaceAll(ids.MustNew(), "-", "")
	if _, err := base.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatalf("create schema: %v", err)
	}
	t.Cleanup(func() {
		_, _ = base.Exec(context.Background(), "DROP SCHEMA "+schema+" CASCADE")
	})
	separator := "?"
	if strings.Contains(dsn, "?") {
		separator = "&"
	}
	scopedDSN := dsn + separator + "options=-csearch_path%3D" + url.QueryEscape(schema)
	pool, err := database.Open(ctx, scopedDSN, database.Options{ConnectTimeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("open schema database: %v", err)
	}
	t.Cleanup(pool.Close)
	if _, err := database.MigrateUp(ctx, pool, filepath.Join("..", "..", "ops", "migrations", "postgres")); err != nil {
		t.Fatalf("migrate schema: %v", err)
	}
	return pool
}

func TestShadowHistoryIsolatedCoverage(t *testing.T) {
	ctx := context.Background()
	pool := openApplicationIsolatedPool(t, ctx)
	now := time.Now().UTC().Truncate(time.Second)
	store := NewShadowHistoryStore(pool)
	first := domain.EventHistoryRecord{
		EventID: ids.MustNew(), AggregateType: "application", AggregateID: ids.MustNew(),
		EventType: "ApplicationCreated",
	}
	if err := store.Record(ctx, first); err != nil {
		t.Fatalf("record default shadow event: %v", err)
	}
	if err := store.Record(ctx, first); err != nil {
		t.Fatalf("duplicate shadow event must be idempotent: %v", err)
	}
	second := domain.EventHistoryRecord{
		EventID: ids.MustNew(), AggregateType: "application", AggregateID: ids.MustNew(),
		EventType: "ApplicationUpdated", Payload: []byte(`{"name":"updated"}`), OccurredAt: now,
	}
	if err := store.Record(ctx, second); err != nil {
		t.Fatalf("record shadow event: %v", err)
	}
	records, total, err := store.ListAll(ctx, 0, -1)
	if err != nil || total != 2 || len(records) != 2 {
		t.Fatalf("ListAll defaults = %d %+v, %v", total, records, err)
	}
	page, total, err := store.ListAll(ctx, 1, 1)
	if err != nil || total != 2 || len(page) != 1 {
		t.Fatalf("ListAll page = %d %+v, %v", total, page, err)
	}
	if _, total, err := store.ListAll(ctx, 5001, 0); err != nil || total != 2 {
		t.Fatalf("ListAll large limit = %d, %v", total, err)
	}
	if err := store.Clear(ctx); err != nil {
		t.Fatalf("clear shadow history: %v", err)
	}
	if _, total, err := store.ListAll(ctx, 10, 0); err != nil || total != 0 {
		t.Fatalf("shadow history after clear = %d, %v", total, err)
	}
	if removed, err := store.Cleanup(ctx, time.Time{}); err != nil || removed != 0 {
		t.Fatalf("shadow cleanup = %d, %v", removed, err)
	}
	if removed, err := (&ShadowHistoryStore{}).Cleanup(ctx, time.Time{}); err != nil || removed != 0 {
		t.Fatalf("nil shadow cleanup = %d, %v", removed, err)
	}
}

func TestHistoryCollectorAndStoreListAllCoverage(t *testing.T) {
	ctx := context.Background()
	pool := openApplicationIsolatedPool(t, ctx)
	now := time.Now().UTC().Truncate(time.Second)
	legacy := NewEventHistoryStore(pool)
	event := domain.EventHistoryRecord{
		EventID: ids.MustNew(), AggregateType: "application", AggregateID: ids.MustNew(),
		EventType: "ApplicationCreated", Payload: []byte(`{}`), OccurredAt: now,
	}
	if err := legacy.Record(ctx, event); err != nil {
		t.Fatalf("record legacy history: %v", err)
	}
	records, total, err := legacy.ListAll(ctx, 0, -1)
	if err != nil || total != 1 || len(records) != 1 {
		t.Fatalf("legacy ListAll defaults = %d %+v, %v", total, records, err)
	}
	if records, total, err := legacy.ListAll(ctx, 2, 0); err != nil || total != 1 || len(records) != 1 {
		t.Fatalf("legacy ListAll page = %d %+v, %v", total, records, err)
	}
	if _, total, err := legacy.ListAll(ctx, 5001, 0); err != nil || total != 1 {
		t.Fatalf("legacy ListAll large limit = %d, %v", total, err)
	}
	metrics := &applicationInfraMetrics{}
	collector := NewHistoryCollector(pool, "coverage-projection", nil)
	collector.Timeout = 0
	collector.CollectMetrics(metrics)
	if metrics.gauges["lioniam_history_shadow_checkpoint_position"] != 0 ||
		metrics.gauges["lioniam_history_legacy_events"] != 1 ||
		metrics.gauges["lioniam_history_shadow_events"] != 0 {
		t.Fatalf("history gauges = %+v", metrics.gauges)
	}
	(&HistoryCollector{}).CollectMetrics(metrics)
	NewHistoryCollector(nil, "coverage-projection", nil).CollectMetrics(metrics)
	collector.CollectMetrics(nil)
	if removed, err := legacy.Cleanup(ctx, now.Add(time.Hour)); err != nil || removed != 1 {
		t.Fatalf("legacy cleanup = %d, %v", removed, err)
	}
	if removed, err := (&EventHistoryStore{}).Cleanup(ctx, time.Time{}); err != nil || removed != 0 {
		t.Fatalf("nil legacy cleanup = %d, %v", removed, err)
	}
	_ = core.Metrics(metrics)
}
