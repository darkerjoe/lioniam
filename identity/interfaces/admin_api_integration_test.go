// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Identity admin API database-backed handler tests
// +----------------------------------------------------------------------
package interfaces

import (
	"context"
	"net/http"
	"os"
	"testing"
	"time"

	auditinfra "github.com/darkerjoe/lioniam/audit/infra"
	identitydomain "github.com/darkerjoe/lioniam/identity/domain"
	identityinfra "github.com/darkerjoe/lioniam/identity/infra"
	identityservice "github.com/darkerjoe/lioniam/identity/service"
	"github.com/darkerjoe/lioniam/platform/database"
	"github.com/darkerjoe/lioniam/platform/ids"
)

func TestIdentityAdminAPIWithDatabase(t *testing.T) {
	dsn := os.Getenv("LIONIAM_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("LIONIAM_TEST_DB_DSN is not set")
	}
	ctx := context.Background()
	pool, err := database.Open(ctx, dsn, database.Options{ConnectTimeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	defer pool.Close()
	now := time.Now().UTC().Truncate(time.Second)
	service, err := identityservice.New(identityservice.Options{
		Users:         identityinfra.NewUserStore(pool),
		Credentials:   identityinfra.NewCredentialStore(pool),
		Sessions:      identityinfra.NewSessionStore(pool),
		Tokens:        identityinfra.NewTokenStore(pool),
		Tx:            database.NewTxManager(pool),
		Outbox:        auditinfra.NewOutboxStore(pool),
		Audit:         auditinfra.NewAuditStore(pool),
		AuthUIBaseURL: "https://auth.example.com",
	})
	if err != nil {
		t.Fatalf("new identity service: %v", err)
	}
	authz := &identityInterfacePermission{}
	api := &API{
		Service: service,
		Tokens:  identityInterfaceTokens{token: identityInterfaceAdminToken()},
		Authz:   authz,
	}
	userID := ids.MustNew()
	email := "identity-api-" + userID + "@example.com"
	user, err := identitydomain.NewUser(identitydomain.NewUserParams{
		ID: userID, Email: email, DisplayName: "Identity API", Status: identitydomain.UserActive,
		CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("new user: %v", err)
	}
	if err := identityinfra.NewUserStore(pool).Create(ctx, user); err != nil {
		t.Fatalf("create user: %v", err)
	}
	reply, err := api.AdminUsersCollection(ctx, identityInterfaceInvocation(http.MethodGet, "/?query="+email+"&status=active", "", nil, "token"))
	if status := identityInterfaceStatus(t, reply, err); status != http.StatusOK {
		t.Fatalf("list users status = %d, want 200", status)
	}
	reply, err = api.AdminUserItem(ctx, identityInterfaceInvocation(http.MethodGet, "/", "", map[string]string{"user_id": userID}, "token"))
	if status := identityInterfaceStatus(t, reply, err); status != http.StatusOK {
		t.Fatalf("get user status = %d, want 200", status)
	}
	reply, err = api.AdminUserItem(ctx, identityInterfaceInvocation(http.MethodPatch, "/",
		`{"display_name":"Updated Identity API","locale":"en-US","timezone":"UTC","profile_claims":{"given_name":"API"}}`,
		map[string]string{"user_id": userID}, "token"))
	if status := identityInterfaceStatus(t, reply, err); status != http.StatusOK {
		t.Fatalf("patch user status = %d, want 200", status)
	}
	updated, err := identityinfra.NewUserStore(pool).FindByID(ctx, userID)
	if err != nil || updated.DisplayName() != "Updated Identity API" || updated.ProfileClaims().GivenName != "API" {
		t.Fatalf("updated user = %+v, %v", updated, err)
	}
	reply, err = api.AdminUserDisable(ctx, identityInterfaceInvocation(http.MethodPost, "/", "", map[string]string{"user_id": userID}, "token"))
	if status := identityInterfaceStatus(t, reply, err); status != http.StatusOK {
		t.Fatalf("disable user status = %d, want 200", status)
	}
	disabled, err := identityinfra.NewUserStore(pool).FindByID(ctx, userID)
	if err != nil || disabled.Status() != identitydomain.UserDisabled {
		t.Fatalf("disabled user = %+v, %v", disabled, err)
	}
	reply, err = api.AdminUserEnable(ctx, identityInterfaceInvocation(http.MethodPost, "/", "", map[string]string{"user_id": userID}, "token"))
	if status := identityInterfaceStatus(t, reply, err); status != http.StatusOK {
		t.Fatalf("enable user status = %d, want 200", status)
	}
	reply, err = api.AdminUserDelete(ctx, identityInterfaceInvocation(http.MethodPost, "/", "", map[string]string{"user_id": userID}, "token"))
	if status := identityInterfaceStatus(t, reply, err); status != http.StatusOK {
		t.Fatalf("delete user status = %d, want 200", status)
	}
	deleted, err := identityinfra.NewUserStore(pool).FindByID(ctx, userID)
	if err != nil || deleted.Status() != identitydomain.UserPendingDeletion {
		t.Fatalf("deleted user = %+v, %v", deleted, err)
	}
}
