// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM admin CLI isolated-schema coverage tests
// +----------------------------------------------------------------------
package main

import (
	"context"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	identitydomain "github.com/darkerjoe/lioniam/identity/domain"
	identityinfra "github.com/darkerjoe/lioniam/identity/infra"
	"github.com/darkerjoe/lioniam/platform/database"
	"github.com/darkerjoe/lioniam/platform/ids"
	"github.com/jackc/pgx/v5/pgxpool"
)

func openCLIAdminIsolatedPool(t *testing.T, ctx context.Context) *pgxpool.Pool {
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
	schema := "cli_admin_" + strings.ReplaceAll(ids.MustNew(), "-", "")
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
		t.Fatalf("migrate isolated schema: %v", err)
	}
	t.Setenv("LIONIAM_DB_DSN", scopedDSN)
	t.Setenv("LIONIAM_ENV", "development")
	return pool
}

func TestAdminCLIIsolatedSigningKeyAndHistoryPaths(t *testing.T) {
	ctx := context.Background()
	pool := openCLIAdminIsolatedPool(t, ctx)
	suffix := ids.MustNew()
	adminEmail := "cli-isolated-admin-" + suffix + "@example.com"
	if err := bootstrapAdmin([]string{
		"-email", adminEmail, "-password", "correct horse battery staple", "-display-name", "CLI Isolated Admin",
	}); err != nil {
		t.Fatalf("bootstrapAdmin: %v", err)
	}

	keyDir := t.TempDir()
	firstKey := filepath.Join(keyDir, "first.pem")
	secondKey := filepath.Join(keyDir, "second.pem")
	if err := genKey([]string{"-out", firstKey, "-alg", "ES256"}); err != nil {
		t.Fatalf("gen first key: %v", err)
	}
	if err := genKey([]string{"-out", secondKey, "-alg", "ES256"}); err != nil {
		t.Fatalf("gen second key: %v", err)
	}
	firstKID := "cli-key-first-" + suffix
	secondKID := "cli-key-second-" + suffix
	if err := registerSigningKey([]string{"-kid", firstKID, "-alg", "ES256", "-file", firstKey}); err != nil {
		t.Fatalf("register first signing key: %v", err)
	}
	if err := registerSigningKey([]string{"-kid", secondKID, "-alg", "ES256", "-file", secondKey}); err != nil {
		t.Fatalf("register second signing key: %v", err)
	}
	if err := listSigningKeys(nil); err != nil {
		t.Fatalf("list signing keys: %v", err)
	}
	if err := activateSigningKey([]string{"-kid", firstKID}); err != nil {
		t.Fatalf("activate first signing key: %v", err)
	}
	if err := activateSigningKey([]string{"-kid", secondKID}); err != nil {
		t.Fatalf("activate second signing key: %v", err)
	}
	if err := retireSigningKey([]string{"-kid", firstKID}); err != nil {
		t.Fatalf("retire first signing key: %v", err)
	}

	now := time.Now().UTC().Truncate(time.Second)
	registrations := identityinfra.NewRegistrationStore(pool)
	approveID := ids.MustNew()
	if err := registrations.Create(ctx, identitydomain.RegistrationRequest{
		ID: approveID, Email: "cli-approve-" + approveID + "@example.com", DisplayName: "CLI Approve",
		Status: identitydomain.RegistrationPendingReview, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("create approve registration: %v", err)
	}
	if err := approveRegistration([]string{"-reviewer-email", adminEmail, "-request-id", approveID}); err != nil {
		t.Fatalf("approveRegistration: %v", err)
	}
	approved, err := registrations.FindByID(ctx, approveID)
	if err != nil || approved.Status != identitydomain.RegistrationApprovedPendingActivation || approved.CreatedUserID == "" {
		t.Fatalf("approved registration = %+v, %v", approved, err)
	}
	rejectID := ids.MustNew()
	if err := registrations.Create(ctx, identitydomain.RegistrationRequest{
		ID: rejectID, Email: "cli-reject-" + rejectID + "@example.com", DisplayName: "CLI Reject",
		Status: identitydomain.RegistrationPendingReview, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("create reject registration: %v", err)
	}
	if err := rejectRegistration([]string{"-reviewer-email", adminEmail, "-request-id", rejectID, "-reason", "not eligible"}); err != nil {
		t.Fatalf("rejectRegistration: %v", err)
	}
	rejected, err := registrations.FindByID(ctx, rejectID)
	if err != nil || rejected.Status != identitydomain.RegistrationRejected || rejected.RejectReason != "not eligible" {
		t.Fatalf("rejected registration = %+v, %v", rejected, err)
	}

	if err := historyAlignCheckpoint([]string{"-target", "legacy"}); err != nil {
		t.Fatalf("align legacy history: %v", err)
	}
	if err := historyAlignCheckpoint([]string{"-target", "shadow"}); err != nil {
		t.Fatalf("align shadow history: %v", err)
	}
	if err := historyBackfill([]string{"-from", "legacy", "-to", "shadow", "-batch-size", "10"}); err != nil {
		t.Fatalf("history backfill: %v", err)
	}
	if err := shadowHistory([]string{"-json", "-fail-on-diff=false"}); err != nil {
		t.Fatalf("shadow history json: %v", err)
	}
	if err := shadowHistory([]string{"-fail-on-diff=false"}); err != nil {
		t.Fatalf("shadow history text: %v", err)
	}
	if err := shadowHistory([]string{"-persist", "-reset-shadow", "-fail-on-diff=false"}); err != nil {
		t.Fatalf("persistent shadow history: %v", err)
	}
}
