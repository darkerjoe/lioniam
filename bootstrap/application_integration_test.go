// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM bootstrap/application_integration_test
// +----------------------------------------------------------------------
package bootstrap

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	applicationdomain "github.com/darkerjoe/lioniam/application/domain"
	applicationinfra "github.com/darkerjoe/lioniam/application/infra"
	applicationservice "github.com/darkerjoe/lioniam/application/service"
	authzinfra "github.com/darkerjoe/lioniam/authz/infra"
	"github.com/darkerjoe/lioniam/platform/config"
	"github.com/darkerjoe/lioniam/platform/ids"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestApplicationRequestAndCatalogIntegration(t *testing.T) {
	dsn := os.Getenv("LIONIAM_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("LIONIAM_TEST_DB_DSN is not set")
	}
	keyPath := writeTestSigningKey(t)
	cfg := config.Config{
		Env: "development", HTTPAddr: "127.0.0.1:0", PublicURL: "http://issuer.test",
		APIAudience: "lioniam-api", AuthUIBaseURL: "http://127.0.0.1:5182/auth",
		DBDSN: dsn, DBMaxConns: 10, DBConnectTTL: 5 * time.Second,
		CookieSecure: false, SessionIdleTTL: 30 * time.Minute, SessionAbsoluteTTL: 12 * time.Hour,
		AuthCodeTTL: time.Minute, AccessTokenTTL: 10 * time.Minute, RefreshTokenTTL: 24 * time.Hour,
		SigningKeyProvider: "file", SigningKeyFile: keyPath, SigningKeyKID: "test", SigningKeyAlg: "RS256",
		AppSecretPepper:  "test-pepper",
		LoginMaxFailures: 5, LoginWindow: 15 * time.Minute,
		RegisterMaxAttempts: 5, RegisterWindow: 15 * time.Minute,
		ResetMaxAttempts: 5, ResetWindow: 15 * time.Minute,
		InvitationMaxAttempts: 20, InvitationWindow: 15 * time.Minute,
	}
	ctx := context.Background()
	app, err := New(ctx, cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("bootstrap.New: %v", err)
	}
	defer app.Close()

	suffix := ids.MustNew()
	applicant, err := app.Authn.BootstrapPasswordUser(ctx, "applicant-"+suffix+"@example.com", "Applicant", "valid password 123")
	if err != nil {
		t.Fatalf("create applicant: %v", err)
	}
	reviewer, err := app.Authn.BootstrapPasswordUser(ctx, "reviewer-"+suffix+"@example.com", "Reviewer", "valid password 123")
	if err != nil {
		t.Fatalf("create reviewer: %v", err)
	}
	other, err := app.Authn.BootstrapPasswordUser(ctx, "other-"+suffix+"@example.com", "Other", "valid password 123")
	if err != nil {
		t.Fatalf("create other: %v", err)
	}
	if err := authzinfra.NewPlatformAdminStore(app.DB).Grant(ctx, reviewer.ID(), ""); err != nil {
		t.Fatalf("grant platform admin: %v", err)
	}

	catalog := []byte(`{"resource_types":[{"key":"workflow","description":"Workflows"}],"permissions":[{"resource":"workflow","action":"read"},{"resource":"workflow","action":"manage"}]}`)
	slug := "appreq-" + suffix
	request, err := app.Apps.CreateRequest(ctx, applicationservice.CreateRequestInput{
		ApplicantUserID: applicant.ID(), Name: "Requested App", Slug: slug,
		RedirectURIs: []string{"https://requested.example.com/callback"}, PostLogoutRedirectURIs: []string{"https://requested.example.com/logout"},
		AllowedGrantTypes: []string{"authorization_code", "refresh_token"}, AllowedScopes: []string{"openid", "profile", "iam.runtime"},
		PermissionCatalog: catalog,
	})
	if err != nil {
		t.Fatalf("CreateRequest: %v", err)
	}
	if request.Status() != applicationdomain.RequestPendingReview || request.ID() == "" {
		t.Fatalf("unexpected request: %+v", request)
	}
	draft := request.PermissionCatalog()
	if len(draft.ResourceTypes) != 1 || len(draft.Permissions) != 2 {
		t.Fatalf("unexpected normalized catalog: %+v", draft)
	}

	if _, err := app.Apps.ApproveRequest(ctx, applicationservice.ApproveRequestInput{RequestID: request.ID(), ReviewerUserID: applicant.ID()}); !errors.Is(err, applicationdomain.ErrSelfReview) {
		t.Fatalf("self approval error = %v, want ErrSelfReview", err)
	}
	if count := auditCount(t, app.DB, "application_request.review_denied", "denied", "self_review"); count < 1 {
		t.Fatalf("self review denied audit count = %d, want at least 1", count)
	}
	approved, err := app.Apps.ApproveRequest(ctx, applicationservice.ApproveRequestInput{RequestID: request.ID(), ReviewerUserID: reviewer.ID()})
	if err != nil {
		t.Fatalf("ApproveRequest: %v", err)
	}
	if approved.App.ClientType() != applicationdomain.ClientConfidential || approved.App.TokenEndpointAuthMethod() != applicationdomain.AuthMethodBasic ||
		approved.App.CreatedByUserID() != reviewer.ID() || approved.Secret == "" {
		t.Fatalf("unexpected approved app: %+v secret_empty=%v", approved.App, approved.Secret == "")
	}
	if _, err := app.Apps.AuthenticateClient(ctx, approved.App.AppID(), approved.Secret, string(applicationdomain.AuthMethodBasic)); err != nil {
		t.Fatalf("approved client authentication failed: %v", err)
	}
	storedRequest, err := applicationinfra.NewRequestStore(app.DB).FindByID(ctx, request.ID())
	if err != nil || storedRequest.Status() != applicationdomain.RequestApproved || storedRequest.CreatedAppID() != approved.App.AppID() || storedRequest.ReviewerUserID() != reviewer.ID() || storedRequest.ReviewedAt() == nil {
		t.Fatalf("unexpected stored request: %+v err=%v", storedRequest, err)
	}
	resourceTypes, err := applicationinfra.NewCatalogStore(app.DB).ListResourceTypes(ctx, approved.App.AppID())
	if err != nil || len(resourceTypes) != 1 || resourceTypes[0].Key != "workflow" {
		t.Fatalf("unexpected resource types: %+v err=%v", resourceTypes, err)
	}
	permissions, err := applicationinfra.NewCatalogStore(app.DB).ListPermissions(ctx, approved.App.AppID())
	if err != nil || len(permissions) != 2 || permissions[0].PermissionKey != slug+".workflow.manage" || permissions[1].PermissionKey != slug+".workflow.read" {
		t.Fatalf("unexpected permissions: %+v err=%v", permissions, err)
	}
	for _, action := range []string{"application_request.created", "application.created", "application.resource_type.registered", "application.permission.registered", "application_request.approved"} {
		if count := auditCount(t, app.DB, action, "success", ""); count == 0 {
			t.Fatalf("missing audit action %s", action)
		}
	}

	newSecret, err := app.Apps.CreateSecret(ctx, approved.App.AppID(), reviewer.ID())
	if err != nil || newSecret.RawSecret == "" || newSecret.Secret.ID == "" {
		t.Fatalf("CreateSecret: %+v err=%v", newSecret, err)
	}
	if _, err := app.Apps.AuthenticateClient(ctx, approved.App.AppID(), newSecret.RawSecret, string(applicationdomain.AuthMethodBasic)); err != nil {
		t.Fatalf("new secret authentication failed: %v", err)
	}
	secretViews, err := app.Apps.ListSecrets(ctx, approved.App.AppID())
	if err != nil || len(secretViews) != 2 {
		t.Fatalf("ListSecrets: %+v err=%v", secretViews, err)
	}
	originalSecretID := ""
	for _, item := range secretViews {
		if item.ID != newSecret.Secret.ID && item.Status == applicationdomain.SecretActive {
			originalSecretID = item.ID
		}
	}
	if originalSecretID == "" {
		t.Fatal("original active secret not found")
	}
	if err := app.Apps.RetireSecret(ctx, approved.App.AppID(), originalSecretID, reviewer.ID()); err != nil {
		t.Fatalf("RetireSecret: %v", err)
	}
	if _, err := app.Apps.AuthenticateClient(ctx, approved.App.AppID(), approved.Secret, string(applicationdomain.AuthMethodBasic)); err == nil {
		t.Fatal("retired secret should not authenticate")
	}
	if _, err := app.Apps.AuthenticateClient(ctx, approved.App.AppID(), newSecret.RawSecret, string(applicationdomain.AuthMethodBasic)); err != nil {
		t.Fatalf("remaining secret should authenticate: %v", err)
	}
	if err := app.Apps.RevokeSecret(ctx, approved.App.AppID(), newSecret.Secret.ID, reviewer.ID()); err != nil {
		t.Fatalf("RevokeSecret: %v", err)
	}
	if _, err := app.Apps.AuthenticateClient(ctx, approved.App.AppID(), newSecret.RawSecret, string(applicationdomain.AuthMethodBasic)); err == nil {
		t.Fatal("revoked secret should not authenticate")
	}
	for _, action := range []string{"application.secret.created", "application.secret.retired", "application.secret.revoked"} {
		if count := auditCount(t, app.DB, action, "success", ""); count == 0 {
			t.Fatalf("missing audit action %s", action)
		}
	}

	rejectRequest, err := app.Apps.CreateRequest(ctx, applicationservice.CreateRequestInput{
		ApplicantUserID: other.ID(), Name: "Rejected App", Slug: "appreq-reject-" + suffix,
		RedirectURIs:      []string{"https://rejected.example.com/callback"},
		AllowedGrantTypes: []string{"authorization_code"}, AllowedScopes: []string{"openid"},
	})
	if err != nil {
		t.Fatalf("CreateRequest reject: %v", err)
	}
	if err := app.Apps.RejectRequest(ctx, applicationservice.RejectRequestInput{RequestID: rejectRequest.ID(), ReviewerUserID: applicant.ID(), Reason: "not eligible"}); !errors.Is(err, applicationdomain.ErrForbidden) {
		t.Fatalf("non-admin reject error = %v, want ErrForbidden", err)
	}
	if count := auditCount(t, app.DB, "application_request.review_denied", "denied", "not_platform_admin"); count == 0 {
		t.Fatal("missing not_platform_admin denied audit")
	}
	if err := app.Apps.RejectRequest(ctx, applicationservice.RejectRequestInput{RequestID: rejectRequest.ID(), ReviewerUserID: reviewer.ID(), Reason: "not eligible"}); err != nil {
		t.Fatalf("RejectRequest: %v", err)
	}
	rejected, err := applicationinfra.NewRequestStore(app.DB).FindByID(ctx, rejectRequest.ID())
	if err != nil || rejected.Status() != applicationdomain.RequestRejected || rejected.RejectReason() != "not eligible" || rejected.ReviewerUserID() != reviewer.ID() || rejected.ReviewedAt() == nil {
		t.Fatalf("unexpected rejected request: %+v err=%v", rejected, err)
	}
	requestEventRows, err := app.DB.Query(ctx, `SELECT event_type FROM outbox_events
		WHERE aggregate_type = 'application_request' AND aggregate_id IN ($1, $2)`, request.ID(), rejectRequest.ID())
	if err != nil {
		t.Fatalf("query application request outbox events: %v", err)
	}
	requestEventTypes := map[string]bool{}
	for requestEventRows.Next() {
		var eventType string
		if err := requestEventRows.Scan(&eventType); err != nil {
			requestEventRows.Close()
			t.Fatalf("scan application request outbox event: %v", err)
		}
		requestEventTypes[eventType] = true
	}
	if err := requestEventRows.Err(); err != nil {
		requestEventRows.Close()
		t.Fatalf("iterate application request outbox events: %v", err)
	}
	requestEventRows.Close()
	for _, eventType := range []string{"application_request.created", "application_request.approved", "application_request.rejected"} {
		if !requestEventTypes[eventType] {
			t.Fatalf("missing application request outbox event %s, got %+v", eventType, requestEventTypes)
		}
	}

	catalogApp, _, err := app.Apps.Create(ctx, applicationservice.CreateInput{
		Name: "Catalog App", Slug: "catalog-" + suffix, ClientType: applicationdomain.ClientPublic,
		TokenEndpointAuthMethod: applicationdomain.AuthMethodNone,
		AllowedGrantTypes:       []string{"authorization_code"}, RedirectURIs: []string{"https://catalog.example.com/callback"},
		AllowedScopes: []string{"openid"},
	})
	if err != nil {
		t.Fatalf("create catalog app: %v", err)
	}
	resourceType, err := app.Apps.RegisterResourceType(ctx, applicationservice.RegisterResourceTypeInput{AppID: catalogApp.AppID(), Key: "workflow", Description: "Workflows", ActorUserID: reviewer.ID()})
	if err != nil {
		t.Fatalf("RegisterResourceType: %v", err)
	}
	if _, err := app.Apps.RegisterResourceType(ctx, applicationservice.RegisterResourceTypeInput{AppID: catalogApp.AppID(), Key: "workflow"}); !errors.Is(err, applicationdomain.ErrAlreadyExists) {
		t.Fatalf("duplicate resource type error = %v, want ErrAlreadyExists", err)
	}
	permission, err := app.Apps.RegisterPermission(ctx, applicationservice.RegisterPermissionInput{AppID: catalogApp.AppID(), ResourceKey: "workflow", Action: "read", ActorUserID: reviewer.ID()})
	if err != nil || permission.PermissionKey != catalogApp.Slug()+".workflow.read" {
		t.Fatalf("RegisterPermission: %+v err=%v", permission, err)
	}
	if _, err := app.Apps.RegisterPermission(ctx, applicationservice.RegisterPermissionInput{AppID: catalogApp.AppID(), ResourceKey: "missing", Action: "read"}); !errors.Is(err, applicationdomain.ErrInvalidCatalog) {
		t.Fatalf("unregistered resource permission error = %v, want ErrInvalidCatalog", err)
	}
	if _, err := app.Apps.RegisterResourceType(ctx, applicationservice.RegisterResourceTypeInput{AppID: "019b0000-0000-7000-8000-000000000001", Key: "workflow"}); !errors.Is(err, applicationdomain.ErrForbidden) {
		t.Fatalf("system catalog error = %v, want ErrForbidden", err)
	}
	if resourceType.ID == "" || !strings.HasSuffix(permission.PermissionKey, ".workflow.read") {
		t.Fatalf("unexpected catalog result: %+v %+v", resourceType, permission)
	}

	eventApp, eventSecret, err := app.Apps.Create(ctx, applicationservice.CreateInput{
		Name: "Event App", Slug: "event-app-" + suffix, ClientType: applicationdomain.ClientConfidential,
		TokenEndpointAuthMethod: applicationdomain.AuthMethodBasic,
		AllowedGrantTypes:       []string{"authorization_code"},
		RedirectURIs:            []string{"https://events.example.com/callback"},
		AllowedScopes:           []string{"openid"},
	})
	if err != nil {
		t.Fatalf("create event app: %v", err)
	}
	updatedEventApp, err := app.Apps.UpdateClient(ctx, applicationservice.UpdateClientInput{
		AppID: eventApp.AppID(), Name: "Event App Updated",
		TokenEndpointAuthMethod: eventApp.TokenEndpointAuthMethod(),
		AllowedGrantTypes:       eventApp.AllowedGrantTypes(), RedirectURIs: eventApp.RedirectURIs(),
		PostLogoutRedirectURIs: eventApp.PostLogoutRedirectURIs(), AllowedScopes: eventApp.AllowedScopes(),
		Branding: eventApp.Branding(), ActorUserID: reviewer.ID(),
	})
	if err != nil || updatedEventApp.Name() != "Event App Updated" {
		t.Fatalf("update event app: %+v err=%v", updatedEventApp, err)
	}
	if _, err := app.Apps.SetApplicationStatus(ctx, eventApp.AppID(), applicationdomain.StatusDisabled, reviewer.ID()); err != nil {
		t.Fatalf("disable event app: %v", err)
	}
	if _, err := app.Apps.SetApplicationStatus(ctx, eventApp.AppID(), applicationdomain.StatusActive, reviewer.ID()); err != nil {
		t.Fatalf("enable event app: %v", err)
	}
	eventSecretRecord, err := app.Apps.CreateSecret(ctx, eventApp.AppID(), reviewer.ID())
	if err != nil {
		t.Fatalf("create event app secret: %v", err)
	}
	if err := app.Apps.RetireSecret(ctx, eventApp.AppID(), eventSecretRecord.Secret.ID, reviewer.ID()); err != nil {
		t.Fatalf("retire event app secret: %v", err)
	}
	if err := app.Apps.RevokeSecret(ctx, eventApp.AppID(), eventSecretRecord.Secret.ID, reviewer.ID()); err != nil {
		t.Fatalf("revoke event app secret: %v", err)
	}
	rows, err := app.DB.Query(ctx, `SELECT event_type, payload::text FROM outbox_events
		WHERE aggregate_type = 'application' AND aggregate_id = $1 ORDER BY created_at, event_type`, eventApp.AppID())
	if err != nil {
		t.Fatalf("query application outbox events: %v", err)
	}
	eventTypes := map[string]bool{}
	for rows.Next() {
		var eventType, payload string
		if err := rows.Scan(&eventType, &payload); err != nil {
			rows.Close()
			t.Fatalf("scan application outbox event: %v", err)
		}
		eventTypes[eventType] = true
		if (eventSecret != "" && strings.Contains(payload, eventSecret)) ||
			(eventSecretRecord.RawSecret != "" && strings.Contains(payload, eventSecretRecord.RawSecret)) {
			rows.Close()
			t.Fatal("application outbox payload leaked the raw client secret")
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		t.Fatalf("iterate application outbox events: %v", err)
	}
	rows.Close()
	for _, eventType := range []string{
		"application.created", "application.updated", "application.disabled", "application.enabled",
		"application.secret.created", "application.secret.retired", "application.secret.revoked",
	} {
		if !eventTypes[eventType] {
			t.Fatalf("missing application outbox event %s, got %+v", eventType, eventTypes)
		}
	}
}

func auditCount(t *testing.T, db *pgxpool.Pool, action, result, reason string) int {
	t.Helper()
	query := `SELECT COUNT(*) FROM audit_events WHERE action = $1 AND result = $2`
	args := []any{action, result}
	if reason != "" {
		query += ` AND reason = $3`
		args = append(args, reason)
	}
	var count int
	if err := db.QueryRow(context.Background(), query, args...).Scan(&count); err != nil {
		t.Fatalf("query audit %s: %v", action, err)
	}
	return count
}
