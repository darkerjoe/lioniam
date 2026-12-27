// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Tenancy admin API database success-path tests
// +----------------------------------------------------------------------
package interfaces

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/darkerjoe/liongo/core"
	auditinfra "github.com/darkerjoe/lioniam/audit/infra"
	identitydomain "github.com/darkerjoe/lioniam/identity/domain"
	identityinfra "github.com/darkerjoe/lioniam/identity/infra"
	oauthservice "github.com/darkerjoe/lioniam/oauth/service"
	"github.com/darkerjoe/lioniam/platform/database"
	"github.com/darkerjoe/lioniam/platform/ids"
	tenancydomain "github.com/darkerjoe/lioniam/tenancy/domain"
	tenancyinfra "github.com/darkerjoe/lioniam/tenancy/infra"
	tenancyservice "github.com/darkerjoe/lioniam/tenancy/service"
	"github.com/jackc/pgx/v5/pgxpool"
)

type tenancyInterfaceTokens struct {
	token oauthservice.AccessToken
	err   error
}

func (t tenancyInterfaceTokens) VerifyAccessToken(context.Context, string) (oauthservice.AccessToken, error) {
	return t.token, t.err
}

type tenancyInterfaceAuthz struct{}

func (tenancyInterfaceAuthz) CheckPlatformAdmin(context.Context, string) error {
	return nil
}

func (tenancyInterfaceAuthz) CheckTenantPermission(context.Context, string, string, string) error {
	return nil
}

type tenancyInterfaceDirectory struct {
	users *identityinfra.UserStore
}

func (d tenancyInterfaceDirectory) ExistsByEmail(ctx context.Context, email string) (bool, error) {
	_, err := d.users.FindByEmail(ctx, email)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, identitydomain.ErrNotFound) {
		return false, nil
	}
	return false, err
}

func (d tenancyInterfaceDirectory) FindByID(ctx context.Context, id string) (tenancydomain.UserSummary, error) {
	user, err := d.users.FindByID(ctx, id)
	if err != nil {
		if errors.Is(err, identitydomain.ErrNotFound) {
			return tenancydomain.UserSummary{}, tenancydomain.ErrNotFound
		}
		return tenancydomain.UserSummary{}, err
	}
	return tenancyInterfaceSummary(user), nil
}

func (d tenancyInterfaceDirectory) FindByEmail(ctx context.Context, email string) (tenancydomain.UserSummary, error) {
	user, err := d.users.FindByEmail(ctx, email)
	if err != nil {
		if errors.Is(err, identitydomain.ErrNotFound) {
			return tenancydomain.UserSummary{}, tenancydomain.ErrNotFound
		}
		return tenancydomain.UserSummary{}, err
	}
	return tenancyInterfaceSummary(user), nil
}

func tenancyInterfaceSummary(user identitydomain.User) tenancydomain.UserSummary {
	return tenancydomain.UserSummary{
		ID: user.ID(), Email: user.Email(), DisplayName: user.DisplayName(), Status: string(user.Status()),
	}
}

func openTenancyInterfaceSchema(t *testing.T, ctx context.Context) *pgxpool.Pool {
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
	schema := "tenancy_api_" + strings.ReplaceAll(ids.MustNew(), "-", "")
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

func tenancyInterfaceUser(t *testing.T, ctx context.Context, pool *pgxpool.Pool, label string) string {
	t.Helper()
	userID := ids.MustNew()
	now := time.Now().UTC().Truncate(time.Second)
	user, err := identitydomain.NewUser(identitydomain.NewUserParams{
		ID: userID, Email: label + "-" + userID + "@example.com", DisplayName: label,
		Status: identitydomain.UserActive, CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("new user: %v", err)
	}
	if err := identityinfra.NewUserStore(pool).Create(ctx, user); err != nil {
		t.Fatalf("create user: %v", err)
	}
	return userID
}

func tenancyInterfaceInvocation(method, target, body string, params map[string]string) core.Invocation {
	request := httptest.NewRequest(method, target, strings.NewReader(body))
	request.Header.Set("Authorization", "Bearer tenancy-admin-token")
	return core.Invocation{Attributes: map[string]any{"api.request": request}, Payload: params}
}

func tenancyInterfaceData(t *testing.T, reply core.Reply, err error) any {
	t.Helper()
	if err != nil {
		t.Fatalf("handler error: %v", err)
	}
	status, ok := reply.Attributes["api.status"].(int)
	if !ok || status != http.StatusOK {
		t.Fatalf("status = %v, data=%+v", reply.Attributes["api.status"], reply.Data)
	}
	envelope, ok := reply.Data.(core.Envelope)
	if !ok {
		t.Fatalf("reply data is not an envelope: %+v", reply.Data)
	}
	return envelope.Data
}

func TestTenancyAdminAPIDatabaseFlows(t *testing.T) {
	ctx := context.Background()
	pool := openTenancyInterfaceSchema(t, ctx)
	adminID := tenancyInterfaceUser(t, ctx, pool, "tenancy-admin")
	memberID := tenancyInterfaceUser(t, ctx, pool, "tenancy-member")
	service, err := tenancyservice.New(tenancyservice.Options{
		Tenants: tenancyinfra.NewTenantStore(pool), Memberships: tenancyinfra.NewMembershipStore(pool),
		Invitations: tenancyinfra.NewInvitationStore(pool),
		Users:       tenancyInterfaceDirectory{users: identityinfra.NewUserStore(pool)},
		Audit:       auditinfra.NewAuditStore(pool), Tx: database.NewTxManager(pool),
		Outbox: auditinfra.NewOutboxStore(pool), AuthUIBaseURL: "https://auth.example.com",
	})
	if err != nil {
		t.Fatalf("new tenancy service: %v", err)
	}
	api := &API{
		Service: service,
		Tokens:  tenancyInterfaceTokens{token: oauthservice.AccessToken{SubjectID: adminID, SubjectType: "user", Scope: "iam.admin"}},
		Authz:   tenancyInterfaceAuthz{},
	}
	suffix := strings.ReplaceAll(ids.MustNew(), "-", "")

	createReply, err := api.AdminTenantsCollection(ctx, tenancyInterfaceInvocation(http.MethodPost, "/admin/tenants",
		fmt.Sprintf(`{"name":"Tenancy API %s","slug":"tenancy-api-%s"}`, suffix, suffix), nil))
	tenantData, ok := tenancyInterfaceData(t, createReply, err).(map[string]any)
	if !ok {
		t.Fatalf("create tenant data = %+v", createReply.Data)
	}
	tenantID, _ := tenantData["id"].(string)
	if tenantID == "" {
		t.Fatalf("create tenant response = %+v", tenantData)
	}
	listReply, err := api.AdminTenantsCollection(ctx, tenancyInterfaceInvocation(http.MethodGet, "/admin/tenants?status=active", "", nil))
	tenancyInterfaceData(t, listReply, err)
	itemReply, err := api.AdminTenantItem(ctx, tenancyInterfaceInvocation(http.MethodGet, "/admin/tenants/"+tenantID,
		"", map[string]string{"tenant_id": tenantID}))
	tenancyInterfaceData(t, itemReply, err)
	patchReply, err := api.AdminTenantItem(ctx, tenancyInterfaceInvocation(http.MethodPatch, "/admin/tenants/"+tenantID,
		`{"name":"Tenancy API Renamed"}`, map[string]string{"tenant_id": tenantID}))
	patched, ok := tenancyInterfaceData(t, patchReply, err).(map[string]any)
	if !ok || patched["name"] != "Tenancy API Renamed" {
		t.Fatalf("patched tenant = %+v", patched)
	}

	memberAddReply, err := api.AdminMembersCollection(ctx, tenancyInterfaceInvocation(http.MethodPost, "/admin/tenants/"+tenantID+"/members",
		fmt.Sprintf(`{"user_id":%q}`, memberID), map[string]string{"tenant_id": tenantID}))
	memberData, ok := tenancyInterfaceData(t, memberAddReply, err).(map[string]any)
	if !ok || memberData["user_id"] != memberID {
		t.Fatalf("added member = %+v", memberData)
	}
	membersReply, err := api.AdminMembersCollection(ctx, tenancyInterfaceInvocation(http.MethodGet, "/admin/tenants/"+tenantID+"/members",
		"", map[string]string{"tenant_id": tenantID}))
	tenancyInterfaceData(t, membersReply, err)
	memberPatchReply, err := api.AdminMemberItem(ctx, tenancyInterfaceInvocation(http.MethodPatch, "/admin/tenants/"+tenantID+"/members/"+memberID,
		`{"status":"disabled"}`, map[string]string{"tenant_id": tenantID, "user_id": memberID}))
	patchedMember, ok := tenancyInterfaceData(t, memberPatchReply, err).(map[string]any)
	if !ok || fmt.Sprint(patchedMember["status"]) != "disabled" {
		t.Fatalf("patched member = %+v", patchedMember)
	}

	inviteReply, err := api.AdminInvitationsCollection(ctx, tenancyInterfaceInvocation(http.MethodPost, "/admin/tenants/"+tenantID+"/invitations",
		fmt.Sprintf(`{"email":"tenancy-invite-%s@example.com","expires_in":3600}`, suffix), map[string]string{"tenant_id": tenantID}))
	inviteData, ok := tenancyInterfaceData(t, inviteReply, err).(map[string]any)
	if !ok {
		t.Fatalf("invite data = %+v", inviteData)
	}
	invitationID, _ := inviteData["invitation_id"].(string)
	if invitationID == "" {
		t.Fatalf("invite response = %+v", inviteData)
	}
	invitationsReply, err := api.AdminInvitationsCollection(ctx, tenancyInterfaceInvocation(http.MethodGet, "/admin/tenants/"+tenantID+"/invitations?status=pending",
		"", map[string]string{"tenant_id": tenantID}))
	tenancyInterfaceData(t, invitationsReply, err)
	revokeReply, err := api.AdminInvitationRevoke(ctx, tenancyInterfaceInvocation(http.MethodPost, "/admin/tenants/"+tenantID+"/invitations/"+invitationID+"/revoke",
		"", map[string]string{"tenant_id": tenantID, "invitation_id": invitationID}))
	tenancyInterfaceData(t, revokeReply, err)
	removeReply, err := api.AdminMemberItem(ctx, tenancyInterfaceInvocation(http.MethodDelete, "/admin/tenants/"+tenantID+"/members/"+memberID,
		"", map[string]string{"tenant_id": tenantID, "user_id": memberID}))
	tenancyInterfaceData(t, removeReply, err)
}
