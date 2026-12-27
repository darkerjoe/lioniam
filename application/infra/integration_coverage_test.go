// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Application PostgreSQL store coverage tests
// +----------------------------------------------------------------------
package infra

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/darkerjoe/lioniam/application/domain"
	identitydomain "github.com/darkerjoe/lioniam/identity/domain"
	identityinfra "github.com/darkerjoe/lioniam/identity/infra"
	"github.com/darkerjoe/lioniam/platform/database"
	"github.com/darkerjoe/lioniam/platform/ids"
	"github.com/jackc/pgx/v5/pgxpool"
)

func openApplicationCoveragePool(t *testing.T, ctx context.Context) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv("LIONIAM_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("LIONIAM_TEST_DB_DSN is not set")
	}
	pool, err := database.Open(ctx, dsn, database.Options{ConnectTimeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	t.Cleanup(func() { pool.Close() })
	return pool
}

func applicationCoverageUser(t *testing.T, ctx context.Context, pool *pgxpool.Pool, now time.Time) string {
	t.Helper()
	userID := ids.MustNew()
	user, err := identitydomain.NewUser(identitydomain.NewUserParams{
		ID: userID, Email: "application-coverage-" + userID + "@example.com", DisplayName: "Application Coverage",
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

func applicationCoverageParams(userID string, now time.Time) domain.NewApplicationParams {
	return domain.NewApplicationParams{
		AppID: ids.MustNew(), Slug: "application-coverage-" + ids.MustNew(), Name: "Application Coverage",
		Status: domain.StatusActive, ClientType: domain.ClientConfidential,
		TokenEndpointAuthMethod: domain.AuthMethodBasic, RequirePKCE: true,
		AllowedGrantTypes:      []string{"authorization_code", "refresh_token"},
		RedirectURIs:           []string{"https://application.example.com/callback"},
		PostLogoutRedirectURIs: []string{"https://application.example.com/logout"},
		AllowedScopes:          []string{"openid", "profile"},
		ClaimPolicy:            domain.DefaultClaimPolicy(),
		Branding:               domain.Branding{DisplayName: "Application Coverage"},
		CreatedByUserID:        userID, CreatedAt: now, UpdatedAt: now,
	}
}

func TestApplicationStoreCoverage(t *testing.T) {
	ctx := context.Background()
	pool := openApplicationCoveragePool(t, ctx)
	now := time.Now().UTC().Truncate(time.Second)
	userID := applicationCoverageUser(t, ctx, pool, now)
	store := NewApplicationStore(pool)
	params := applicationCoverageParams(userID, now)
	app, err := domain.NewApplication(params)
	if err != nil {
		t.Fatalf("new application: %v", err)
	}
	if err := store.Create(ctx, app); err != nil {
		t.Fatalf("create application: %v", err)
	}
	if got, err := store.FindByID(ctx, app.AppID()); err != nil || got.Slug() != app.Slug() || got.Branding().DisplayName != "Application Coverage" {
		t.Fatalf("find application by id = %+v, %v", got, err)
	}
	if got, err := store.FindBySlug(ctx, app.Slug()); err != nil || got.AppID() != app.AppID() {
		t.Fatalf("find application by slug = %+v, %v", got, err)
	}
	if _, err := store.FindByID(ctx, ids.MustNew()); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("missing application err = %v", err)
	}
	if _, err := store.FindBySlug(ctx, "missing-"+ids.MustNew()); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("missing application slug err = %v", err)
	}
	duplicateParams := applicationCoverageParams(userID, now)
	duplicateParams.Slug = app.Slug()
	duplicate, err := domain.NewApplication(duplicateParams)
	if err != nil {
		t.Fatalf("new duplicate application: %v", err)
	}
	if err := store.Create(ctx, duplicate); !errors.Is(err, domain.ErrAlreadyExists) {
		t.Fatalf("duplicate application err = %v, want ErrAlreadyExists", err)
	}
	if apps, err := store.List(ctx, domain.StatusActive, 500, 0); err != nil || len(apps) == 0 {
		t.Fatalf("list applications = %d, %v", len(apps), err)
	}
	if total, err := store.Count(ctx, domain.StatusActive); err != nil || total < 1 {
		t.Fatalf("count applications = %d, %v", total, err)
	}
	updated, err := app.Update(domain.ApplicationUpdate{
		Name: "Application Coverage Updated", TokenEndpointAuthMethod: domain.AuthMethodPost,
		RequirePKCE: true, AllowedGrantTypes: []string{"authorization_code"}, RedirectURIs: []string{"https://application.example.com/callback"},
		PostLogoutRedirectURIs: []string{"https://application.example.com/logout"}, AllowedScopes: []string{"openid"},
		ClaimPolicy: domain.DefaultClaimPolicy(), Branding: domain.Branding{DisplayName: "Updated"},
		UpdatedAt: now.Add(time.Minute),
	})
	if err != nil {
		t.Fatalf("update application domain: %v", err)
	}
	if err := store.Update(ctx, updated); err != nil {
		t.Fatalf("update application: %v", err)
	}
	if got, err := store.FindByID(ctx, app.AppID()); err != nil || got.Name() != "Application Coverage Updated" || got.TokenEndpointAuthMethod() != domain.AuthMethodPost {
		t.Fatalf("updated application = %+v, %v", got, err)
	}
	missingParams := applicationCoverageParams(userID, now)
	missing, err := domain.NewApplication(missingParams)
	if err != nil {
		t.Fatalf("new missing application: %v", err)
	}
	if err := store.Update(ctx, missing); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("update missing application err = %v", err)
	}
}

func TestSecretStoreCoverage(t *testing.T) {
	ctx := context.Background()
	pool := openApplicationCoveragePool(t, ctx)
	now := time.Now().UTC().Truncate(time.Second)
	userID := applicationCoverageUser(t, ctx, pool, now)
	params := applicationCoverageParams(userID, now)
	app, err := domain.NewApplication(params)
	if err != nil {
		t.Fatalf("new application: %v", err)
	}
	if err := NewApplicationStore(pool).Create(ctx, app); err != nil {
		t.Fatalf("create application: %v", err)
	}
	store := NewSecretStore(pool)
	secretID := ids.MustNew()
	secret := domain.AppSecret{
		ID: secretID, AppID: app.AppID(), SecretPrefix: "liam_test", SecretHash: "hash-" + secretID,
		Status: domain.SecretActive, CreatedAt: now, CreatedByUserID: userID,
	}
	if err := store.Create(ctx, secret); err != nil {
		t.Fatalf("create secret: %v", err)
	}
	if got, err := store.FindByID(ctx, app.AppID(), secretID); err != nil || got.SecretHash != secret.SecretHash || got.CreatedByUserID != userID {
		t.Fatalf("find secret = %+v, %v", got, err)
	}
	if list, err := store.ListByAppID(ctx, app.AppID()); err != nil || len(list) != 1 {
		t.Fatalf("list secrets = %+v, %v", list, err)
	}
	if active, err := store.FindActiveByAppID(ctx, app.AppID()); err != nil || len(active) != 1 {
		t.Fatalf("active secrets = %+v, %v", active, err)
	}
	if err := store.Retire(ctx, app.AppID(), secretID, now.Add(time.Minute)); err != nil {
		t.Fatalf("retire secret: %v", err)
	}
	if got, err := store.FindByID(ctx, app.AppID(), secretID); err != nil || got.Status != domain.SecretRetired || got.RetiredAt == nil {
		t.Fatalf("retired secret = %+v, %v", got, err)
	}
	if active, err := store.FindActiveByAppID(ctx, app.AppID()); err != nil || len(active) != 0 {
		t.Fatalf("active secrets after retire = %+v, %v", active, err)
	}
	if err := store.Retire(ctx, app.AppID(), secretID, now.Add(2*time.Minute)); !errors.Is(err, domain.ErrSecretNotFound) {
		t.Fatalf("second retire err = %v", err)
	}
	if err := store.Revoke(ctx, app.AppID(), secretID, now.Add(2*time.Minute)); err != nil {
		t.Fatalf("revoke secret: %v", err)
	}
	if got, err := store.FindByID(ctx, app.AppID(), secretID); err != nil || got.Status != domain.SecretRevoked {
		t.Fatalf("revoked secret = %+v, %v", got, err)
	}
	if _, err := store.FindByID(ctx, app.AppID(), ids.MustNew()); !errors.Is(err, domain.ErrSecretNotFound) {
		t.Fatalf("missing secret err = %v", err)
	}
	if err := store.Revoke(ctx, app.AppID(), ids.MustNew(), now); !errors.Is(err, domain.ErrSecretNotFound) {
		t.Fatalf("revoke missing secret err = %v", err)
	}
}

func TestCatalogStoreCoverage(t *testing.T) {
	ctx := context.Background()
	pool := openApplicationCoveragePool(t, ctx)
	now := time.Now().UTC().Truncate(time.Second)
	userID := applicationCoverageUser(t, ctx, pool, now)
	params := applicationCoverageParams(userID, now)
	app, err := domain.NewApplication(params)
	if err != nil {
		t.Fatalf("new application: %v", err)
	}
	if err := NewApplicationStore(pool).Create(ctx, app); err != nil {
		t.Fatalf("create application: %v", err)
	}
	store := NewCatalogStore(pool)
	resourceType := domain.ResourceType{
		ID: ids.MustNew(), AppID: app.AppID(), Key: "workflow", Description: "Workflows", CreatedAt: now,
	}
	if err := store.CreateResourceType(ctx, resourceType); err != nil {
		t.Fatalf("create resource type: %v", err)
	}
	if got, err := store.FindResourceType(ctx, app.AppID(), "workflow"); err != nil || got.ID != resourceType.ID {
		t.Fatalf("find resource type = %+v, %v", got, err)
	}
	if list, err := store.ListResourceTypes(ctx, app.AppID()); err != nil || len(list) != 1 {
		t.Fatalf("list resource types = %+v, %v", list, err)
	}
	if err := store.CreateResourceType(ctx, resourceType); !errors.Is(err, domain.ErrAlreadyExists) {
		t.Fatalf("duplicate resource type err = %v", err)
	}
	if _, err := store.FindResourceType(ctx, app.AppID(), "missing"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("missing resource type err = %v", err)
	}
	permission := domain.Permission{
		ID: ids.MustNew(), AppID: app.AppID(), PermissionKey: app.Slug() + ".workflow.read",
		ResourceType: app.Slug() + ".workflow", Action: "read", Description: "Read workflows", CreatedAt: now,
	}
	if err := store.CreatePermission(ctx, permission); err != nil {
		t.Fatalf("create permission: %v", err)
	}
	if got, err := store.FindPermission(ctx, permission.PermissionKey); err != nil || got.ID != permission.ID {
		t.Fatalf("find permission = %+v, %v", got, err)
	}
	if list, err := store.FindPermissionsByIDs(ctx, []string{permission.ID}); err != nil || len(list) != 1 {
		t.Fatalf("find permissions by ids = %+v, %v", list, err)
	}
	if list, err := store.FindPermissionsByIDs(ctx, nil); err != nil || len(list) != 0 {
		t.Fatalf("find permissions by empty ids = %+v, %v", list, err)
	}
	if list, err := store.ListPermissions(ctx, app.AppID()); err != nil || len(list) != 1 {
		t.Fatalf("list permissions = %+v, %v", list, err)
	}
	if list, err := store.ListAllPermissions(ctx); err != nil || len(list) == 0 {
		t.Fatalf("list all permissions = %d, %v", len(list), err)
	}
	if err := store.CreatePermission(ctx, permission); !errors.Is(err, domain.ErrAlreadyExists) {
		t.Fatalf("duplicate permission err = %v", err)
	}
	if _, err := store.FindPermission(ctx, "missing-"+ids.MustNew()); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("missing permission err = %v", err)
	}
}

func TestRequestStoreCoverage(t *testing.T) {
	ctx := context.Background()
	pool := openApplicationCoveragePool(t, ctx)
	now := time.Now().UTC().Truncate(time.Second)
	userID := applicationCoverageUser(t, ctx, pool, now)
	params := applicationCoverageParams(userID, now)
	app, err := domain.NewApplication(params)
	if err != nil {
		t.Fatalf("new application: %v", err)
	}
	if err := NewApplicationStore(pool).Create(ctx, app); err != nil {
		t.Fatalf("create application: %v", err)
	}
	store := NewRequestStore(pool)
	request, err := domain.NewApplicationRequest(domain.NewApplicationRequestParams{
		ID: ids.MustNew(), ApplicantUserID: userID, Name: "Request Coverage", Slug: "request-coverage-" + ids.MustNew(),
		RedirectURIs:      []string{"https://request.example.com/callback"},
		AllowedGrantTypes: []string{"authorization_code"}, AllowedScopes: []string{"openid"},
		PermissionCatalog: domain.CatalogDraft{
			ResourceTypes: []domain.CatalogResourceType{{Key: "workflow"}},
			Permissions:   []domain.CatalogPermission{{Resource: "workflow", Action: "read"}},
		},
		Status: domain.RequestPendingReview, CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if err := store.Create(ctx, request); err != nil {
		t.Fatalf("create request: %v", err)
	}
	if got, err := store.FindByID(ctx, request.ID()); err != nil || got.Slug() != request.Slug() || got.Status() != domain.RequestPendingReview {
		t.Fatalf("find request = %+v, %v", got, err)
	}
	if got, err := store.FindByIDForUpdate(ctx, request.ID()); err != nil || got.ID() != request.ID() {
		t.Fatalf("find request for update = %+v, %v", got, err)
	}
	if list, err := store.List(ctx, domain.RequestPendingReview, 500, 0); err != nil || len(list) == 0 {
		t.Fatalf("list requests = %d, %v", len(list), err)
	}
	if total, err := store.Count(ctx, domain.RequestPendingReview); err != nil || total < 1 {
		t.Fatalf("count requests = %d, %v", total, err)
	}
	approved, err := request.Approve(userID, app.AppID(), now.Add(time.Minute))
	if err != nil {
		t.Fatalf("approve request: %v", err)
	}
	if err := store.Update(ctx, approved); err != nil {
		t.Fatalf("update request: %v", err)
	}
	if got, err := store.FindByID(ctx, request.ID()); err != nil || got.Status() != domain.RequestApproved || got.CreatedAppID() != app.AppID() {
		t.Fatalf("approved request = %+v, %v", got, err)
	}
	if _, err := store.FindByID(ctx, ids.MustNew()); !errors.Is(err, domain.ErrRequestNotFound) {
		t.Fatalf("missing request err = %v", err)
	}
	if _, err := store.FindByIDForUpdate(ctx, ids.MustNew()); !errors.Is(err, domain.ErrRequestNotFound) {
		t.Fatalf("missing request for update err = %v", err)
	}
	missing := approved
	missing = missing.ClearEvents()
	if err := store.Update(ctx, missing); err != nil {
		t.Fatalf("update request idempotent: %v", err)
	}
	if err := store.Update(ctx, request); err != nil {
		t.Fatalf("update request rollback status: %v", err)
	}
	missingID, err := domain.NewApplicationRequest(domain.NewApplicationRequestParams{
		ID: ids.MustNew(), ApplicantUserID: userID, Name: "Missing Request", Slug: "missing-request-" + ids.MustNew(),
		RedirectURIs: []string{"https://request.example.com/callback"}, AllowedGrantTypes: []string{"authorization_code"},
		AllowedScopes: []string{"openid"}, Status: domain.RequestPendingReview, CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("new missing request: %v", err)
	}
	if err := store.Update(ctx, missingID); !errors.Is(err, domain.ErrRequestNotFound) {
		t.Fatalf("update missing request err = %v", err)
	}
}

func TestEventHistoryStoreCoverage(t *testing.T) {
	ctx := context.Background()
	pool := openApplicationCoveragePool(t, ctx)
	now := time.Now().UTC().Truncate(time.Second)
	appID := ids.MustNew()
	store := NewEventHistoryStore(pool)
	event := domain.EventHistoryRecord{
		EventID: ids.MustNew(), AggregateType: "application", AggregateID: appID,
		EventType: "ApplicationCreated", Payload: []byte(`{"name":"coverage"}`), OccurredAt: now,
	}
	if err := store.Record(ctx, event); err != nil {
		t.Fatalf("record event: %v", err)
	}
	if err := store.Record(ctx, event); err != nil {
		t.Fatalf("idempotent record event: %v", err)
	}
	if got, err := store.FindByID(ctx, event.EventID); err != nil || got.EventType != event.EventType || string(got.Payload) == "" {
		t.Fatalf("find event = %+v, %v", got, err)
	}
	if _, err := store.FindByID(ctx, ids.MustNew()); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("missing event err = %v", err)
	}
	if list, total, err := store.ListAll(ctx, 10, 0); err != nil || total < 1 || len(list) == 0 {
		t.Fatalf("list all events = %d/%d, %v", len(list), total, err)
	}
	if list, total, err := store.List(ctx, "application", appID, "ApplicationCreated", 10, 0); err != nil || total != 1 || len(list) != 1 {
		t.Fatalf("list events = %d/%d, %v", len(list), total, err)
	}
	if _, _, err := store.List(ctx, "application", appID, "OtherEvent", 10, 0); err != nil {
		t.Fatalf("list other events: %v", err)
	}
	defaults := domain.EventHistoryRecord{
		EventID: ids.MustNew(), AggregateType: "application", AggregateID: appID, EventType: "Defaults",
	}
	if err := store.Record(ctx, defaults); err != nil {
		t.Fatalf("record default event: %v", err)
	}
	if got, err := store.FindByID(ctx, defaults.EventID); err != nil || string(got.Payload) != "{}" {
		t.Fatalf("default event = %+v, %v", got, err)
	}
	if deleted, err := store.Cleanup(ctx, time.Unix(0, 0).UTC()); err != nil || deleted != 0 {
		t.Fatalf("cleanup old events = %d, %v", deleted, err)
	}
	shadow := NewEventHistoryStoreForTable(pool, ShadowHistoryTable)
	if shadow == nil {
		t.Fatal("shadow history store must not be nil")
	}
}
