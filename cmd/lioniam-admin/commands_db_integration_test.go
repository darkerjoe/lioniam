// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM admin CLI database path tests
// +----------------------------------------------------------------------
package main

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/darkerjoe/lioniam/platform/database"
	"github.com/darkerjoe/lioniam/platform/ids"
)

func TestAdminCLIDatabasePaths(t *testing.T) {
	dsn := os.Getenv("LIONIAM_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("LIONIAM_TEST_DB_DSN is not set")
	}
	t.Setenv("LIONIAM_DB_DSN", dsn)
	t.Setenv("LIONIAM_ENV", "development")
	ctx := context.Background()
	pool, err := database.Open(ctx, dsn, database.Options{ConnectTimeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	t.Cleanup(pool.Close)

	suffix := ids.MustNew()
	adminEmail := "cli-admin-" + suffix + "@example.com"
	if err := bootstrapAdmin([]string{
		"-email", adminEmail, "-password", "correct horse battery staple", "-display-name", "CLI Admin",
	}); err != nil {
		t.Fatalf("bootstrapAdmin: %v", err)
	}
	var adminID string
	if err := pool.QueryRow(ctx, `SELECT id::text FROM users WHERE email = $1`, adminEmail).Scan(&adminID); err != nil {
		t.Fatalf("find bootstrapped admin: %v", err)
	}
	var isPlatformAdmin bool
	if err := pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM platform_admins WHERE user_id = $1::uuid)`, adminID).Scan(&isPlatformAdmin); err != nil || !isPlatformAdmin {
		t.Fatalf("platform admin flag = %v, %v", isPlatformAdmin, err)
	}
	applicantEmail := "cli-applicant-" + suffix + "@example.com"
	if err := bootstrapAdmin([]string{
		"-email", applicantEmail, "-password", "correct horse battery staple", "-display-name", "CLI Applicant",
	}); err != nil {
		t.Fatalf("bootstrap applicant: %v", err)
	}

	tenantSlug := "cli-tenant-" + suffix
	if err := createTenant([]string{"-name", "CLI Tenant", "-slug", tenantSlug}); err != nil {
		t.Fatalf("createTenant: %v", err)
	}
	var tenantID string
	if err := pool.QueryRow(ctx, `SELECT id::text FROM tenants WHERE slug = $1`, tenantSlug).Scan(&tenantID); err != nil {
		t.Fatalf("find tenant: %v", err)
	}

	appSlug := "cli-app-" + suffix
	if err := createApplication([]string{
		"-name", "CLI App", "-slug", appSlug,
		"-redirect-uris", "https://cli.example.com/callback", "-scopes", "openid,profile",
		"-grant-types", "authorization_code,refresh_token", "-created-by", adminEmail,
	}); err != nil {
		t.Fatalf("createApplication: %v", err)
	}
	var appID string
	if err := pool.QueryRow(ctx, `SELECT app_id::text FROM applications WHERE slug = $1`, appSlug).Scan(&appID); err != nil {
		t.Fatalf("find application: %v", err)
	}
	if err := setClaimPolicy([]string{"-slug", appSlug, "-policy", `{"id_token":["name"],"userinfo":["name"]}`}); err != nil {
		t.Fatalf("setClaimPolicy: %v", err)
	}
	if err := setUserProfile([]string{
		"-email", adminEmail, "-display-name", "CLI Admin Updated", "-locale", "en-US", "-timezone", "UTC",
		"-profile-claims", `{"given_name":"CLI"}`,
	}); err != nil {
		t.Fatalf("setUserProfile: %v", err)
	}

	if err := createAppSecret([]string{"-app-id", appID, "-actor-email", adminEmail}); err != nil {
		t.Fatalf("createAppSecret: %v", err)
	}
	var firstSecretID string
	if err := pool.QueryRow(ctx, `SELECT id::text FROM app_secrets WHERE app_id = $1::uuid ORDER BY created_at DESC LIMIT 1`, appID).Scan(&firstSecretID); err != nil {
		t.Fatalf("find created secret: %v", err)
	}
	if err := listAppSecrets([]string{"-app-id", appID}); err != nil {
		t.Fatalf("listAppSecrets: %v", err)
	}
	if err := retireAppSecret([]string{"-app-id", appID, "-secret-id", firstSecretID, "-actor-email", adminEmail}); err != nil {
		t.Fatalf("retireAppSecret: %v", err)
	}
	if err := createAppSecret([]string{"-app-id", appID}); err != nil {
		t.Fatalf("create second app secret: %v", err)
	}
	var secondSecretID string
	if err := pool.QueryRow(ctx, `SELECT id::text FROM app_secrets WHERE app_id = $1::uuid AND status = 'active' ORDER BY created_at DESC LIMIT 1`, appID).Scan(&secondSecretID); err != nil {
		t.Fatalf("find active secret: %v", err)
	}
	if err := revokeAppSecret([]string{"-app-id", appID, "-secret-id", secondSecretID}); err != nil {
		t.Fatalf("revokeAppSecret: %v", err)
	}

	requestSlug := "cli-request-" + suffix
	createRequestArgs := []string{
		"-applicant-email", applicantEmail, "-name", "CLI Request", "-slug", requestSlug,
		"-redirect-uris", "https://cli.example.com/callback", "-grant-types", "authorization_code",
		"-scopes", "openid,profile",
	}
	if err := createApplicationRequest(createRequestArgs); err != nil {
		t.Fatalf("createApplicationRequest: %v", err)
	}
	var requestID string
	if err := pool.QueryRow(ctx, `SELECT id::text FROM application_requests WHERE slug = $1`, requestSlug).Scan(&requestID); err != nil {
		t.Fatalf("find application request: %v", err)
	}
	if err := listApplicationRequests(nil); err != nil {
		t.Fatalf("listApplicationRequests: %v", err)
	}
	if err := approveApplicationRequest([]string{"-request-id", requestID, "-reviewer-email", adminEmail}); err != nil {
		t.Fatalf("approveApplicationRequest: %v", err)
	}
	rejectSlug := "cli-reject-" + suffix
	rejectArgs := []string{
		"-applicant-email", applicantEmail, "-name", "CLI Rejected", "-slug", rejectSlug,
		"-redirect-uris", "https://cli.example.com/callback", "-grant-types", "authorization_code",
		"-scopes", "openid",
	}
	if err := createApplicationRequest(rejectArgs); err != nil {
		t.Fatalf("create rejection request: %v", err)
	}
	var rejectID string
	if err := pool.QueryRow(ctx, `SELECT id::text FROM application_requests WHERE slug = $1`, rejectSlug).Scan(&rejectID); err != nil {
		t.Fatalf("find rejection request: %v", err)
	}
	if err := rejectApplicationRequest([]string{"-request-id", rejectID, "-reviewer-email", adminEmail, "-reason", "not eligible"}); err != nil {
		t.Fatalf("rejectApplicationRequest: %v", err)
	}

	if err := registerResourceType([]string{
		"-app-id", appID, "-key", "workflow", "-description", "Workflows", "-actor-email", adminEmail,
	}); err != nil {
		t.Fatalf("registerResourceType: %v", err)
	}
	if err := registerPermission([]string{
		"-app-id", appID, "-resource", "workflow", "-action", "read", "-description", "Read workflows",
		"-actor-email", adminEmail,
	}); err != nil {
		t.Fatalf("registerPermission: %v", err)
	}
	if err := inviteUser([]string{
		"-tenant-id", tenantID, "-email", "cli-invite-" + suffix + "@example.com",
		"-invited-by", adminEmail, "-role-codes", "tenant_admin",
	}); err != nil {
		t.Fatalf("inviteUser: %v", err)
	}
	if err := ensureAdminClient(nil); err != nil {
		t.Fatalf("ensureAdminClient: %v", err)
	}
	if err := listSigningKeys(nil); err != nil {
		t.Fatalf("listSigningKeys: %v", err)
	}
}
