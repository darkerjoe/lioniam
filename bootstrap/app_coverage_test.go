// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Bootstrap assembly and user directory coverage tests
// +----------------------------------------------------------------------
package bootstrap

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	identitydomain "github.com/darkerjoe/lioniam/identity/domain"
	identityinfra "github.com/darkerjoe/lioniam/identity/infra"
	"github.com/darkerjoe/lioniam/platform/config"
	"github.com/darkerjoe/lioniam/platform/database"
	"github.com/darkerjoe/lioniam/platform/ids"
)

func TestBootstrapNewWithoutDatabase(t *testing.T) {
	ctx := context.Background()
	application, err := New(ctx, config.Config{
		HTTPAddr: ":0", HistoryMode: config.HistoryModeLegacy, PublicURL: "http://localhost:8080",
	}, nil)
	if err != nil {
		t.Fatalf("New without database: %v", err)
	}
	defer application.Close()
	if application.DB != nil || application.Handler == nil || application.App == nil || application.Auth != nil {
		t.Fatalf("application without database = %+v", application)
	}
	live := httptest.NewRecorder()
	application.Handler.ServeHTTP(live, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if live.Code != http.StatusOK {
		t.Fatalf("live status = %d", live.Code)
	}
	ready := httptest.NewRecorder()
	application.Handler.ServeHTTP(ready, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if ready.Code != http.StatusServiceUnavailable {
		t.Fatalf("ready status = %d body=%s", ready.Code, ready.Body.String())
	}
	var nilApplication *Application
	nilApplication.Close()
}

func TestBootstrapNewDatabaseAndTenancyErrors(t *testing.T) {
	ctx := context.Background()
	if _, err := New(ctx, config.Config{
		HTTPAddr: ":0", HistoryMode: config.HistoryModeLegacy, PublicURL: "http://localhost:8080",
		DBDSN: "postgres://%zz",
	}, nil); err == nil {
		t.Fatal("invalid database DSN must fail")
	}
	dsn := os.Getenv("LIONIAM_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("LIONIAM_TEST_DB_DSN is not set")
	}
	if _, err := New(ctx, config.Config{
		HTTPAddr: ":0", HistoryMode: config.HistoryModeLegacy, PublicURL: "http://localhost:8080",
		DBDSN: dsn, Env: "production", DBConnectTTL: 5 * time.Second,
	}, nil); err == nil {
		t.Fatal("missing production email payload key must fail tenancy assembly")
	}
}

func TestBootstrapUserDirectoryCoverage(t *testing.T) {
	ctx := context.Background()
	dsn := os.Getenv("LIONIAM_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("LIONIAM_TEST_DB_DSN is not set")
	}
	pool, err := database.Open(ctx, dsn, database.Options{ConnectTimeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	defer pool.Close()
	userID := ids.MustNew()
	now := time.Now().UTC().Truncate(time.Second)
	email := "bootstrap-directory-" + userID + "@example.com"
	user, err := identitydomain.NewUser(identitydomain.NewUserParams{
		ID: userID, Email: email, DisplayName: "Bootstrap Directory",
		Status: identitydomain.UserActive, CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("new user: %v", err)
	}
	if err := identityinfra.NewUserStore(pool).Create(ctx, user); err != nil {
		t.Fatalf("create user: %v", err)
	}
	directory := &userDirectory{users: identityinfra.NewUserStore(pool)}
	if exists, err := directory.ExistsByEmail(ctx, email); err != nil || !exists {
		t.Fatalf("ExistsByEmail(%q) = %v, %v", email, exists, err)
	}
	if exists, err := directory.ExistsByEmail(ctx, "missing-"+email); err != nil || exists {
		t.Fatalf("ExistsByEmail(missing) = %v, %v", exists, err)
	}
	found, err := directory.FindByID(ctx, userID)
	if err != nil || found.ID != userID || found.Email != email || found.Status != "active" {
		t.Fatalf("FindByID = %+v, %v", found, err)
	}
	found, err = directory.FindByEmail(ctx, email)
	if err != nil || found.ID != userID {
		t.Fatalf("FindByEmail = %+v, %v", found, err)
	}
	if _, err := directory.FindByID(ctx, ids.MustNew()); err == nil {
		t.Fatal("missing FindByID must fail")
	}
	if _, err := directory.FindByEmail(ctx, "missing-"+email); err == nil {
		t.Fatal("missing FindByEmail must fail")
	}
}
