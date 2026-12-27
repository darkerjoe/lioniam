// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Application interface database success-path tests
// +----------------------------------------------------------------------
package interfaces

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/darkerjoe/liongo/core"
	applicationinfra "github.com/darkerjoe/lioniam/application/infra"
	applicationservice "github.com/darkerjoe/lioniam/application/service"
	auditinfra "github.com/darkerjoe/lioniam/audit/infra"
	authzinfra "github.com/darkerjoe/lioniam/authz/infra"
	identitydomain "github.com/darkerjoe/lioniam/identity/domain"
	identityinfra "github.com/darkerjoe/lioniam/identity/infra"
	oauthservice "github.com/darkerjoe/lioniam/oauth/service"
	"github.com/darkerjoe/lioniam/platform/clock"
	"github.com/darkerjoe/lioniam/platform/database"
	"github.com/darkerjoe/lioniam/platform/ids"
	"github.com/jackc/pgx/v5/pgxpool"
)

func openApplicationInterfaceSchema(t *testing.T, ctx context.Context) *pgxpool.Pool {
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
	schema := "application_api_" + strings.ReplaceAll(ids.MustNew(), "-", "")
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

func applicationInterfaceUser(t *testing.T, ctx context.Context, pool *pgxpool.Pool, label string) string {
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

func applicationInterfaceData(t *testing.T, reply core.Reply, err error) any {
	t.Helper()
	if status := appInterfaceStatus(t, reply, err); status != http.StatusOK {
		t.Fatalf("status = %d, data=%+v", status, reply.Data)
	}
	envelope, ok := reply.Data.(core.Envelope)
	if !ok {
		t.Fatalf("reply data is not an envelope: %+v", reply.Data)
	}
	return envelope.Data
}

func TestApplicationInterfaceDatabaseFlows(t *testing.T) {
	ctx := context.Background()
	pool := openApplicationInterfaceSchema(t, ctx)
	adminID := applicationInterfaceUser(t, ctx, pool, "application-admin")
	applicantID := applicationInterfaceUser(t, ctx, pool, "application-applicant")
	if err := authzinfra.NewPlatformAdminStore(pool).Grant(ctx, adminID, ""); err != nil {
		t.Fatalf("grant platform admin: %v", err)
	}
	service, err := applicationservice.New(applicationservice.Options{
		Apps: applicationinfra.NewApplicationStore(pool), Secrets: applicationinfra.NewSecretStore(pool),
		Requests: applicationinfra.NewRequestStore(pool), Catalog: applicationinfra.NewCatalogStore(pool),
		Tx: database.NewTxManager(pool), Clock: clock.System{}, SecretPepper: "application-api-test-pepper",
		Audit: auditinfra.NewAuditStore(pool), Outbox: auditinfra.NewOutboxStore(pool),
		History: applicationinfra.NewEventHistoryStore(pool), Reviewers: authzinfra.NewPlatformAdminStore(pool),
	})
	if err != nil {
		t.Fatalf("new application service: %v", err)
	}
	admin := &API{
		Service: service,
		Tokens:  appInterfaceTokens{token: oauthservice.AccessToken{SubjectID: adminID, SubjectType: "user", Scope: "iam.admin"}},
		Authz:   appInterfaceAuthz{},
	}
	runtime := &API{
		Service: service,
		Tokens:  appInterfaceTokens{token: oauthservice.AccessToken{SubjectID: applicantID, SubjectType: "user", Scope: "iam.runtime"}},
		Authz:   appInterfaceAuthz{},
	}
	suffix := strings.ReplaceAll(ids.MustNew(), "-", "")
	slug := "api-app-" + suffix

	createReply, err := admin.AdminApplicationsCollection(ctx, appInterfaceInvocation(http.MethodPost, "/admin/applications",
		fmt.Sprintf(`{"name":"API App %s","slug":%q,"client_type":"confidential","token_endpoint_auth_method":"client_secret_basic",`+
			`"allowed_grant_types":["authorization_code","refresh_token"],"redirect_uris":["https://app.example.com/callback"],`+
			`"allowed_scopes":["openid","profile"]}`, suffix, slug), nil, true))
	created := applicationInterfaceData(t, createReply, err).(map[string]any)
	application := created["application"].(map[string]any)
	appID := application["app_id"].(string)
	if appID == "" || application["slug"] != slug || created["app_secret"] == nil {
		t.Fatalf("create application response = %+v", created)
	}

	listReply, err := admin.AdminApplicationsCollection(ctx, appInterfaceInvocation(http.MethodGet, "/admin/applications?status=active", "", nil, true))
	applicationInterfaceData(t, listReply, err)
	itemReply, err := admin.AdminApplicationItem(ctx, appInterfaceInvocation(http.MethodGet, "/admin/applications/"+appID, "", map[string]string{"app_id": appID}, true))
	item := applicationInterfaceData(t, itemReply, err).(map[string]any)
	if item["app_id"] != appID {
		t.Fatalf("application item = %+v", item)
	}
	patchReply, err := admin.AdminApplicationItem(ctx, appInterfaceInvocation(http.MethodPatch, "/admin/applications/"+appID,
		`{"name":"API App Renamed"}`, map[string]string{"app_id": appID}, true))
	patched := applicationInterfaceData(t, patchReply, err).(map[string]any)
	if patched["name"] != "API App Renamed" {
		t.Fatalf("patched application = %+v", patched)
	}
	disableReply, err := admin.AdminDisableApplication(ctx, appInterfaceInvocation(http.MethodPost, "/admin/applications/"+appID+"/disable", "", map[string]string{"app_id": appID}, true))
	applicationInterfaceData(t, disableReply, err)
	enableReply, err := admin.AdminEnableApplication(ctx, appInterfaceInvocation(http.MethodPost, "/admin/applications/"+appID+"/enable", "", map[string]string{"app_id": appID}, true))
	applicationInterfaceData(t, enableReply, err)

	secretsReply, err := admin.AdminSecretsCollection(ctx, appInterfaceInvocation(http.MethodGet, "/admin/applications/"+appID+"/secrets", "", map[string]string{"app_id": appID}, true))
	applicationInterfaceData(t, secretsReply, err)
	firstSecretReply, err := admin.AdminSecretsCollection(ctx, appInterfaceInvocation(http.MethodPost, "/admin/applications/"+appID+"/secrets", "", map[string]string{"app_id": appID}, true))
	firstSecret := applicationInterfaceData(t, firstSecretReply, err).(map[string]any)["secret"].(map[string]any)
	secondSecretReply, err := admin.AdminSecretsCollection(ctx, appInterfaceInvocation(http.MethodPost, "/admin/applications/"+appID+"/secrets", "", map[string]string{"app_id": appID}, true))
	secondSecret := applicationInterfaceData(t, secondSecretReply, err).(map[string]any)["secret"].(map[string]any)
	retireReply, err := admin.AdminSecretRetire(ctx, appInterfaceInvocation(http.MethodPost, "/admin/applications/"+appID+"/secrets/"+firstSecret["id"].(string)+"/retire",
		"", map[string]string{"app_id": appID, "secret_id": firstSecret["id"].(string)}, true))
	applicationInterfaceData(t, retireReply, err)
	revokeReply, err := admin.AdminSecretRevoke(ctx, appInterfaceInvocation(http.MethodPost, "/admin/applications/"+appID+"/secrets/"+secondSecret["id"].(string)+"/revoke",
		"", map[string]string{"app_id": appID, "secret_id": secondSecret["id"].(string)}, true))
	applicationInterfaceData(t, revokeReply, err)

	resourceTypeReply, err := admin.AdminResourceTypeCreate(ctx, appInterfaceInvocation(http.MethodPost, "/admin/applications/"+appID+"/resource-types",
		`{"key":"document","description":"Documents"}`, map[string]string{"app_id": appID}, true))
	applicationInterfaceData(t, resourceTypeReply, err)
	resourceTypesReply, err := admin.AdminResourceTypeCreate(ctx, appInterfaceInvocation(http.MethodGet, "/admin/applications/"+appID+"/resource-types",
		"", map[string]string{"app_id": appID}, true))
	applicationInterfaceData(t, resourceTypesReply, err)
	resourceType := slug + ".document"
	permissionReply, err := admin.AdminPermissionCreate(ctx, appInterfaceInvocation(http.MethodPost, "/admin/applications/"+appID+"/permissions",
		fmt.Sprintf(`{"permission_key":%q,"resource_type":%q,"action":"read","description":"Read documents"}`, resourceType+".read", resourceType),
		map[string]string{"app_id": appID}, true))
	applicationInterfaceData(t, permissionReply, err)

	requestSlug := "runtime-app-" + suffix
	requestReply, err := runtime.CreateApplicationRequest(ctx, appInterfaceInvocation(http.MethodPost, "/applications/requests",
		fmt.Sprintf(`{"name":"Runtime App %s","slug":%q,"redirect_uris":["https://runtime.example.com/callback"],`+
			`"allowed_grant_types":["authorization_code","refresh_token"],"allowed_scopes":["openid","profile"]}`, suffix, requestSlug), nil, true))
	request := applicationInterfaceData(t, requestReply, err).(map[string]any)
	requestID := request["id"].(string)
	if requestID == "" {
		t.Fatalf("create request response = %+v", request)
	}
	requestsReply, err := admin.AdminRequestsCollection(ctx, appInterfaceInvocation(http.MethodGet, "/admin/requests?status=pending_review", "", nil, true))
	applicationInterfaceData(t, requestsReply, err)
	requestEventsReply, err := admin.AdminApplicationRequestEvents(ctx, appInterfaceInvocation(http.MethodGet, "/admin/requests/"+requestID+"/events",
		"", map[string]string{"id": requestID}, true))
	applicationInterfaceData(t, requestEventsReply, err)
	approveReply, err := admin.AdminRequestApprove(ctx, appInterfaceInvocation(http.MethodPost, "/admin/requests/"+requestID+"/approve",
		"", map[string]string{"id": requestID}, true))
	approved := applicationInterfaceData(t, approveReply, err).(map[string]any)
	if approved["application"] == nil || approved["app_secret"] == nil {
		t.Fatalf("approve response = %+v", approved)
	}

	rejectRequestReply, err := runtime.CreateApplicationRequest(ctx, appInterfaceInvocation(http.MethodPost, "/applications/requests",
		fmt.Sprintf(`{"name":"Rejected App %s","slug":"rejected-app-%s","redirect_uris":["https://rejected.example.com/callback"],`+
			`"allowed_grant_types":["authorization_code"],"allowed_scopes":["openid"]}`, suffix, suffix), nil, true))
	rejectRequest := applicationInterfaceData(t, rejectRequestReply, err).(map[string]any)
	rejectID := rejectRequest["id"].(string)
	rejectReply, err := admin.AdminRequestReject(ctx, appInterfaceInvocation(http.MethodPost, "/admin/requests/"+rejectID+"/reject",
		`{"reason":"not eligible"}`, map[string]string{"id": rejectID}, true))
	rejected := applicationInterfaceData(t, rejectReply, err).(map[string]any)
	if rejected["id"] != rejectID || rejected["reject_reason"] != "not eligible" {
		t.Fatalf("reject response = %+v", rejected)
	}

	eventsReply, err := admin.AdminApplicationEvents(ctx, appInterfaceInvocation(http.MethodGet, "/admin/applications/"+appID+"/events",
		"", map[string]string{"app_id": appID}, true))
	applicationInterfaceData(t, eventsReply, err)
	domainEventsReply, err := admin.AdminDomainEvents(ctx, appInterfaceInvocation(http.MethodGet,
		"/admin/domain-events?aggregate_type=application&aggregate_id="+appID, "", nil, true))
	applicationInterfaceData(t, domainEventsReply, err)
}
