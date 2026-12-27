// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Application service use case tests with in-memory fakes
// +----------------------------------------------------------------------
package service

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/darkerjoe/lioniam/application/domain"
	auditdomain "github.com/darkerjoe/lioniam/audit/domain"
	"github.com/darkerjoe/lioniam/platform/clock"
	"github.com/darkerjoe/lioniam/platform/crypto"
)

const (
	appSvcTestAppID      = "019b0000-0000-7000-8000-000000000101"
	appSvcTestUserID     = "019b0000-0000-7000-8000-000000000102"
	appSvcTestReviewerID = "019b0000-0000-7000-8000-000000000103"
	appSvcTestRequestID  = "019b0000-0000-7000-8000-000000000104"
	appSvcTestRedirect   = "https://client.example.com/callback"
)

var appSvcTestNow = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

type fakeAppSvcAppRepo struct {
	apps        map[string]domain.Application
	listResult  []domain.Application
	countResult int64
	createErr   error
	updateErr   error
	findErr     error
	slugErr     error
	listErr     error
	countErr    error
	listStatus  domain.Status
	listLimit   int
	listOffset  int
}

func (r *fakeAppSvcAppRepo) Create(_ context.Context, app domain.Application) error {
	if r.createErr != nil {
		return r.createErr
	}
	r.apps[app.AppID()] = app
	return nil
}

func (r *fakeAppSvcAppRepo) Update(_ context.Context, app domain.Application) error {
	if r.updateErr != nil {
		return r.updateErr
	}
	r.apps[app.AppID()] = app
	return nil
}

func (r *fakeAppSvcAppRepo) FindByID(_ context.Context, appID string) (domain.Application, error) {
	if r.findErr != nil {
		return domain.Application{}, r.findErr
	}
	app, ok := r.apps[appID]
	if !ok {
		return domain.Application{}, domain.ErrNotFound
	}
	return app, nil
}

func (r *fakeAppSvcAppRepo) FindBySlug(_ context.Context, slug string) (domain.Application, error) {
	if r.slugErr != nil {
		return domain.Application{}, r.slugErr
	}
	for _, app := range r.apps {
		if app.Slug() == slug {
			return app, nil
		}
	}
	return domain.Application{}, domain.ErrNotFound
}

func (r *fakeAppSvcAppRepo) List(_ context.Context, status domain.Status, limit, offset int) ([]domain.Application, error) {
	r.listStatus, r.listLimit, r.listOffset = status, limit, offset
	if r.listErr != nil {
		return nil, r.listErr
	}
	return r.listResult, nil
}

func (r *fakeAppSvcAppRepo) Count(context.Context, domain.Status) (int64, error) {
	if r.countErr != nil {
		return 0, r.countErr
	}
	return r.countResult, nil
}

type fakeAppSvcSecretRepo struct {
	secrets   []domain.AppSecret
	createErr error
	findErr   error
	listErr   error
	retireErr error
	revokeErr error
}

func (r *fakeAppSvcSecretRepo) Create(_ context.Context, secret domain.AppSecret) error {
	if r.createErr != nil {
		return r.createErr
	}
	r.secrets = append(r.secrets, secret)
	return nil
}

func (r *fakeAppSvcSecretRepo) FindActiveByAppID(_ context.Context, appID string) ([]domain.AppSecret, error) {
	if r.listErr != nil {
		return nil, r.listErr
	}
	var result []domain.AppSecret
	for _, secret := range r.secrets {
		if secret.AppID == appID && secret.Status == domain.SecretActive {
			result = append(result, secret)
		}
	}
	return result, nil
}

func (r *fakeAppSvcSecretRepo) ListByAppID(_ context.Context, appID string) ([]domain.AppSecret, error) {
	if r.listErr != nil {
		return nil, r.listErr
	}
	var result []domain.AppSecret
	for _, secret := range r.secrets {
		if secret.AppID == appID {
			result = append(result, secret)
		}
	}
	return result, nil
}

func (r *fakeAppSvcSecretRepo) FindByID(_ context.Context, appID, secretID string) (domain.AppSecret, error) {
	if r.findErr != nil {
		return domain.AppSecret{}, r.findErr
	}
	for _, secret := range r.secrets {
		if secret.AppID == appID && secret.ID == secretID {
			return secret, nil
		}
	}
	return domain.AppSecret{}, domain.ErrSecretNotFound
}

func (r *fakeAppSvcSecretRepo) Retire(_ context.Context, appID, secretID string, now time.Time) error {
	if r.retireErr != nil {
		return r.retireErr
	}
	for i := range r.secrets {
		if r.secrets[i].AppID == appID && r.secrets[i].ID == secretID {
			r.secrets[i].Status = domain.SecretRetired
			r.secrets[i].RetiredAt = &now
		}
	}
	return nil
}

func (r *fakeAppSvcSecretRepo) Revoke(_ context.Context, appID, secretID string, now time.Time) error {
	if r.revokeErr != nil {
		return r.revokeErr
	}
	for i := range r.secrets {
		if r.secrets[i].AppID == appID && r.secrets[i].ID == secretID {
			r.secrets[i].Status = domain.SecretRevoked
			r.secrets[i].RetiredAt = &now
		}
	}
	return nil
}

type fakeAppSvcRequestRepo struct {
	requests   map[string]domain.ApplicationRequest
	createErr  error
	updateErr  error
	findErr    error
	listErr    error
	countErr   error
	listLimit  int
	listOffset int
}

func (r *fakeAppSvcRequestRepo) Create(_ context.Context, request domain.ApplicationRequest) error {
	if r.createErr != nil {
		return r.createErr
	}
	r.requests[request.ID()] = request
	return nil
}

func (r *fakeAppSvcRequestRepo) FindByID(_ context.Context, requestID string) (domain.ApplicationRequest, error) {
	if r.findErr != nil {
		return domain.ApplicationRequest{}, r.findErr
	}
	request, ok := r.requests[requestID]
	if !ok {
		return domain.ApplicationRequest{}, domain.ErrRequestNotFound
	}
	return request, nil
}

func (r *fakeAppSvcRequestRepo) FindByIDForUpdate(ctx context.Context, requestID string) (domain.ApplicationRequest, error) {
	return r.FindByID(ctx, requestID)
}

func (r *fakeAppSvcRequestRepo) Update(_ context.Context, request domain.ApplicationRequest) error {
	if r.updateErr != nil {
		return r.updateErr
	}
	r.requests[request.ID()] = request
	return nil
}

func (r *fakeAppSvcRequestRepo) List(_ context.Context, _ domain.RequestStatus, limit, offset int) ([]domain.ApplicationRequest, error) {
	r.listLimit, r.listOffset = limit, offset
	if r.listErr != nil {
		return nil, r.listErr
	}
	return nil, nil
}

func (r *fakeAppSvcRequestRepo) Count(context.Context, domain.RequestStatus) (int64, error) {
	if r.countErr != nil {
		return 0, r.countErr
	}
	return 0, nil
}

type fakeAppSvcCatalog struct {
	resourceTypes []domain.ResourceType
	permissions   []domain.Permission
	createErr     error
	findErr       error
	listErr       error
}

func (c *fakeAppSvcCatalog) CreateResourceType(_ context.Context, resourceType domain.ResourceType) error {
	if c.createErr != nil {
		return c.createErr
	}
	c.resourceTypes = append(c.resourceTypes, resourceType)
	return nil
}

func (c *fakeAppSvcCatalog) FindResourceType(_ context.Context, appID, key string) (domain.ResourceType, error) {
	if c.findErr != nil {
		return domain.ResourceType{}, c.findErr
	}
	for _, item := range c.resourceTypes {
		if item.AppID == appID && item.Key == key {
			return item, nil
		}
	}
	return domain.ResourceType{}, domain.ErrNotFound
}

func (c *fakeAppSvcCatalog) ListResourceTypes(_ context.Context, appID string) ([]domain.ResourceType, error) {
	if c.listErr != nil {
		return nil, c.listErr
	}
	var result []domain.ResourceType
	for _, item := range c.resourceTypes {
		if item.AppID == appID {
			result = append(result, item)
		}
	}
	return result, nil
}

func (c *fakeAppSvcCatalog) CreatePermission(_ context.Context, permission domain.Permission) error {
	if c.createErr != nil {
		return c.createErr
	}
	c.permissions = append(c.permissions, permission)
	return nil
}

func (c *fakeAppSvcCatalog) FindPermission(_ context.Context, permissionKey string) (domain.Permission, error) {
	if c.findErr != nil {
		return domain.Permission{}, c.findErr
	}
	for _, item := range c.permissions {
		if item.PermissionKey == permissionKey {
			return item, nil
		}
	}
	return domain.Permission{}, domain.ErrNotFound
}

func (c *fakeAppSvcCatalog) FindPermissionsByIDs(_ context.Context, ids []string) ([]domain.Permission, error) {
	if c.listErr != nil {
		return nil, c.listErr
	}
	wanted := make(map[string]bool, len(ids))
	for _, id := range ids {
		wanted[id] = true
	}
	var result []domain.Permission
	for _, item := range c.permissions {
		if wanted[item.ID] {
			result = append(result, item)
		}
	}
	return result, nil
}

func (c *fakeAppSvcCatalog) ListPermissions(_ context.Context, appID string) ([]domain.Permission, error) {
	if c.listErr != nil {
		return nil, c.listErr
	}
	var result []domain.Permission
	for _, item := range c.permissions {
		if item.AppID == appID {
			result = append(result, item)
		}
	}
	return result, nil
}

type fakeAppSvcTx struct {
	calls int
	err   error
}

func (t *fakeAppSvcTx) WithTx(ctx context.Context, fn func(context.Context) error) error {
	t.calls++
	if t.err != nil {
		return t.err
	}
	return fn(ctx)
}

type fakeAppSvcAudit struct {
	events []auditdomain.AuditEvent
	err    error
}

func (a *fakeAppSvcAudit) Record(_ context.Context, event auditdomain.AuditEvent) error {
	if a.err != nil {
		return a.err
	}
	a.events = append(a.events, event)
	return nil
}

type fakeAppSvcOutbox struct {
	events []auditdomain.OutboxEvent
	err    error
}

func (o *fakeAppSvcOutbox) Enqueue(_ context.Context, event auditdomain.OutboxEvent) error {
	if o.err != nil {
		return o.err
	}
	o.events = append(o.events, event)
	return nil
}

type fakeAppSvcHistory struct {
	records       []domain.EventHistoryRecord
	aggregateType string
	aggregateID   string
	eventType     string
	limit, offset int
	err           error
}

func (h *fakeAppSvcHistory) Record(context.Context, domain.EventHistoryRecord) error {
	return h.err
}

func (h *fakeAppSvcHistory) List(_ context.Context, aggregateType, aggregateID, eventType string, limit, offset int) ([]domain.EventHistoryRecord, int64, error) {
	h.aggregateType, h.aggregateID, h.eventType, h.limit, h.offset = aggregateType, aggregateID, eventType, limit, offset
	if h.err != nil {
		return nil, 0, h.err
	}
	return h.records, int64(len(h.records)), nil
}

func (h *fakeAppSvcHistory) Cleanup(context.Context, time.Time) (int64, error) {
	return 0, h.err
}

type fakeAppSvcReviewers struct {
	admin bool
	err   error
	calls int
}

func (r *fakeAppSvcReviewers) IsPlatformAdmin(context.Context, string) (bool, error) {
	r.calls++
	return r.admin, r.err
}

type appSvcFixture struct {
	svc       *Service
	apps      *fakeAppSvcAppRepo
	secrets   *fakeAppSvcSecretRepo
	requests  *fakeAppSvcRequestRepo
	catalog   *fakeAppSvcCatalog
	tx        *fakeAppSvcTx
	audit     *fakeAppSvcAudit
	outbox    *fakeAppSvcOutbox
	history   *fakeAppSvcHistory
	reviewers *fakeAppSvcReviewers
}

func newAppSvcFixture(t *testing.T) *appSvcFixture {
	t.Helper()
	fixture := &appSvcFixture{
		apps:      &fakeAppSvcAppRepo{apps: map[string]domain.Application{}},
		secrets:   &fakeAppSvcSecretRepo{},
		requests:  &fakeAppSvcRequestRepo{requests: map[string]domain.ApplicationRequest{}},
		catalog:   &fakeAppSvcCatalog{},
		tx:        &fakeAppSvcTx{},
		audit:     &fakeAppSvcAudit{},
		outbox:    &fakeAppSvcOutbox{},
		history:   &fakeAppSvcHistory{},
		reviewers: &fakeAppSvcReviewers{admin: true},
	}
	svc, err := New(Options{
		Apps: fixture.apps, Secrets: fixture.secrets, Requests: fixture.requests,
		Catalog: fixture.catalog, Tx: fixture.tx, Clock: clock.Fixed{At: appSvcTestNow},
		SecretPepper: "test-pepper", Audit: fixture.audit, Outbox: fixture.outbox,
		History: fixture.history, Reviewers: fixture.reviewers,
	})
	if err != nil {
		t.Fatalf("new application service: %v", err)
	}
	fixture.svc = svc
	return fixture
}

func appSvcTestApplication(t *testing.T, slug string, clientType domain.ClientType, auth domain.AuthMethod, system bool) domain.Application {
	t.Helper()
	if system {
		app, err := domain.NewApplication(domain.NewApplicationParams{
			AppID: appSvcTestAppID, Slug: slug, Name: "System App", Status: domain.StatusActive,
			IsSystem: true, CreatedAt: appSvcTestNow, UpdatedAt: appSvcTestNow,
		})
		if err != nil {
			t.Fatalf("new system application: %v", err)
		}
		return app
	}
	grants := []string{"authorization_code"}
	if clientType == domain.ClientPublic {
		auth = domain.AuthMethodNone
		grants = []string{"authorization_code"}
	}
	if auth == "" {
		auth = domain.AuthMethodBasic
	}
	app, err := domain.NewApplication(domain.NewApplicationParams{
		AppID: appSvcTestAppID, Slug: slug, Name: "Test App", Status: domain.StatusActive,
		ClientType: clientType, TokenEndpointAuthMethod: auth, RequirePKCE: true,
		AllowedGrantTypes: grants, RedirectURIs: []string{appSvcTestRedirect},
		AllowedScopes: []string{"openid", "profile"}, CreatedAt: appSvcTestNow, UpdatedAt: appSvcTestNow,
	})
	if err != nil {
		t.Fatalf("new application: %v", err)
	}
	return app
}

func appSvcTestRequest(t *testing.T, id, applicant, slug string, status domain.RequestStatus) domain.ApplicationRequest {
	t.Helper()
	request, err := domain.NewApplicationRequest(domain.NewApplicationRequestParams{
		ID: id, ApplicantUserID: applicant, Name: "Requested App", Slug: slug,
		RedirectURIs: []string{appSvcTestRedirect}, AllowedGrantTypes: []string{"authorization_code"},
		AllowedScopes: []string{"openid"}, Status: status,
		PermissionCatalog: domain.CatalogDraft{
			ResourceTypes: []domain.CatalogResourceType{{Key: "workflow"}},
			Permissions:   []domain.CatalogPermission{{Resource: "workflow", Action: "read"}},
		},
		CreatedAt: appSvcTestNow, UpdatedAt: appSvcTestNow,
	})
	if err != nil {
		t.Fatalf("new application request: %v", err)
	}
	return request.RecordCreated(appSvcTestNow)
}

func TestNewApplicationServiceRequiresDependencies(t *testing.T) {
	fixture := newAppSvcFixture(t)
	base := Options{
		Apps: fixture.apps, Requests: fixture.requests, Catalog: fixture.catalog, Tx: fixture.tx,
		Outbox: fixture.outbox, History: fixture.history,
	}
	tests := []struct {
		name   string
		mutate func(*Options)
	}{
		{"missing apps", func(o *Options) { o.Apps = nil }},
		{"missing requests", func(o *Options) { o.Requests = nil }},
		{"missing catalog", func(o *Options) { o.Catalog = nil }},
		{"missing tx", func(o *Options) { o.Tx = nil }},
		{"missing outbox", func(o *Options) { o.Outbox = nil }},
		{"missing history", func(o *Options) { o.History = nil }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			opts := base
			test.mutate(&opts)
			if _, err := New(opts); err == nil {
				t.Fatalf("New(%s) succeeded without required dependency", test.name)
			}
		})
	}
	if _, err := New(base); err != nil {
		t.Fatalf("minimal options rejected: %v", err)
	}
}

func TestCreateConfidentialApplicationIssuesSecretOnce(t *testing.T) {
	fixture := newAppSvcFixture(t)
	app, rawSecret, err := fixture.svc.Create(context.Background(), CreateInput{
		Name: "Client App", Slug: "client-app", ClientType: domain.ClientConfidential,
		TokenEndpointAuthMethod: domain.AuthMethodBasic,
		AllowedGrantTypes:       []string{"authorization_code"}, RedirectURIs: []string{appSvcTestRedirect},
		AllowedScopes: []string{"openid"}, CreatedByUserID: appSvcTestUserID,
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if app.AppID() == "" || rawSecret == "" || len(fixture.secrets.secrets) != 1 {
		t.Fatalf("app=%+v secret=%q secrets=%d", app, rawSecret, len(fixture.secrets.secrets))
	}
	if !crypto.VerifyAppSecret(rawSecret, fixture.secrets.secrets[0].SecretHash, "test-pepper") {
		t.Fatal("stored secret hash does not verify raw secret")
	}
	if len(fixture.audit.events) == 0 || fixture.audit.events[0].Action != "application.created" {
		t.Fatalf("audit events = %+v", fixture.audit.events)
	}
	if len(fixture.outbox.events) < 2 {
		t.Fatalf("outbox events = %d, want application + secret events", len(fixture.outbox.events))
	}
	if fixture.outbox.events[0].AggregateType != "application" || fixture.outbox.events[0].AggregateID != app.AppID() {
		t.Fatalf("outbox aggregate = %+v", fixture.outbox.events[0])
	}
	if fixture.tx.calls != 1 {
		t.Fatalf("transaction calls = %d, want 1", fixture.tx.calls)
	}
}

func TestCreatePublicApplicationSkipsSecret(t *testing.T) {
	fixture := newAppSvcFixture(t)
	app, rawSecret, err := fixture.svc.Create(context.Background(), CreateInput{
		Name: "Public App", Slug: "public-app", ClientType: domain.ClientPublic,
		AllowedGrantTypes: []string{"authorization_code"}, RedirectURIs: []string{appSvcTestRedirect},
		AllowedScopes: []string{"openid"},
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if rawSecret != "" || len(fixture.secrets.secrets) != 0 {
		t.Fatalf("public application got a secret: %q", rawSecret)
	}
	if app.TokenEndpointAuthMethod() != domain.AuthMethodNone {
		t.Fatalf("auth method = %q, want none", app.TokenEndpointAuthMethod())
	}
	if len(fixture.outbox.events) != 1 {
		t.Fatalf("outbox events = %d, want 1", len(fixture.outbox.events))
	}
}

func TestCreateApplicationRejectsInvalidInput(t *testing.T) {
	fixture := newAppSvcFixture(t)
	if _, _, err := fixture.svc.Create(context.Background(), CreateInput{
		Name: "Bad App", Slug: "Bad Slug", ClientType: domain.ClientConfidential,
		TokenEndpointAuthMethod: domain.AuthMethodBasic,
		AllowedGrantTypes:       []string{"authorization_code"}, RedirectURIs: []string{appSvcTestRedirect},
		AllowedScopes: []string{"openid"},
	}); err == nil {
		t.Fatal("invalid slug must be rejected")
	}
	if fixture.tx.calls != 0 || len(fixture.audit.events) != 0 {
		t.Fatalf("invalid create touched side effects: tx=%d audit=%d", fixture.tx.calls, len(fixture.audit.events))
	}
}

func TestCreateApplicationPropagatesRepositoryFailures(t *testing.T) {
	fixture := newAppSvcFixture(t)
	fixture.secrets.createErr = errors.New("secret store down")
	_, _, err := fixture.svc.Create(context.Background(), CreateInput{
		Name: "Client App", Slug: "client-app", ClientType: domain.ClientConfidential,
		TokenEndpointAuthMethod: domain.AuthMethodBasic,
		AllowedGrantTypes:       []string{"authorization_code"}, RedirectURIs: []string{appSvcTestRedirect},
		AllowedScopes: []string{"openid"},
	})
	if err == nil || !strings.Contains(err.Error(), "secret store down") {
		t.Fatalf("err = %v, want secret store failure", err)
	}

	fixture = newAppSvcFixture(t)
	fixture.outbox.err = errors.New("outbox down")
	if _, _, err := fixture.svc.Create(context.Background(), CreateInput{
		Name: "Client App", Slug: "client-app", ClientType: domain.ClientPublic,
		AllowedGrantTypes: []string{"authorization_code"}, RedirectURIs: []string{appSvcTestRedirect},
		AllowedScopes: []string{"openid"},
	}); err == nil || !strings.Contains(err.Error(), "outbox down") {
		t.Fatalf("err = %v, want outbox failure", err)
	}
}

func TestFindApplicationMethods(t *testing.T) {
	fixture := newAppSvcFixture(t)
	app := appSvcTestApplication(t, "client-app", domain.ClientConfidential, domain.AuthMethodBasic, false)
	fixture.apps.apps[app.AppID()] = app
	if found, err := fixture.svc.FindByID(context.Background(), app.AppID()); err != nil || found.Slug() != "client-app" {
		t.Fatalf("FindByID = %+v, %v", found, err)
	}
	if _, err := fixture.svc.FindByID(context.Background(), "not-a-uuid"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("invalid UUID err = %v, want ErrNotFound", err)
	}
	if found, err := fixture.svc.FindBySlug(context.Background(), "client-app"); err != nil || found.AppID() != app.AppID() {
		t.Fatalf("FindBySlug = %+v, %v", found, err)
	}
	if _, err := fixture.svc.FindResourceType(context.Background(), "not-a-uuid", "workflow"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("invalid app UUID err = %v, want ErrNotFound", err)
	}
}

func TestListApplicationsNormalizesPagingAndStatus(t *testing.T) {
	fixture := newAppSvcFixture(t)
	fixture.apps.listResult = []domain.Application{appSvcTestApplication(t, "client-app", domain.ClientConfidential, domain.AuthMethodBasic, false)}
	fixture.apps.countResult = 7
	apps, total, err := fixture.svc.ListApplications(context.Background(), " active ", 0, -5)
	if err != nil {
		t.Fatalf("ListApplications: %v", err)
	}
	if len(apps) != 1 || total != 7 {
		t.Fatalf("apps=%d total=%d", len(apps), total)
	}
	if fixture.apps.listStatus != domain.StatusActive || fixture.apps.listLimit != 20 || fixture.apps.listOffset != 0 {
		t.Fatalf("repo args status=%q limit=%d offset=%d", fixture.apps.listStatus, fixture.apps.listLimit, fixture.apps.listOffset)
	}
	if _, _, err := fixture.svc.ListApplications(context.Background(), "unknown", 0, 0); err == nil {
		t.Fatal("unknown status must be rejected")
	}
	if _, _, err := fixture.svc.ListApplications(context.Background(), "", 500, 10); err != nil {
		t.Fatalf("ListApplications: %v", err)
	}
	if fixture.apps.listLimit != 100 {
		t.Fatalf("limit = %d, want 100", fixture.apps.listLimit)
	}
}

func TestApplicationCatalogPassThrough(t *testing.T) {
	fixture := newAppSvcFixture(t)
	app := appSvcTestApplication(t, "client-app", domain.ClientConfidential, domain.AuthMethodBasic, false)
	fixture.apps.apps[app.AppID()] = app
	fixture.catalog.resourceTypes = []domain.ResourceType{{ID: "rt-1", AppID: app.AppID(), Key: "workflow"}}
	fixture.catalog.permissions = []domain.Permission{{ID: "perm-1", AppID: app.AppID(), PermissionKey: "client-app.workflow.read", ResourceType: "client-app.workflow", Action: "read"}}
	if got, err := fixture.svc.FindPermission(context.Background(), "client-app.workflow.read"); err != nil || got.ID != "perm-1" {
		t.Fatalf("FindPermission = %+v, %v", got, err)
	}
	if got, err := fixture.svc.FindResourceType(context.Background(), app.AppID(), "workflow"); err != nil || got.Key != "workflow" {
		t.Fatalf("FindResourceType = %+v, %v", got, err)
	}
	if got, err := fixture.svc.ListResourceTypes(context.Background(), app.AppID()); err != nil || len(got) != 1 {
		t.Fatalf("ListResourceTypes = %+v, %v", got, err)
	}
	if got, err := fixture.svc.ListPermissions(context.Background(), app.AppID()); err != nil || len(got) != 1 {
		t.Fatalf("ListPermissions = %+v, %v", got, err)
	}
	if got, err := fixture.svc.FindPermissionsByIDs(context.Background(), []string{"perm-1", "missing"}); err != nil || len(got) != 1 {
		t.Fatalf("FindPermissionsByIDs = %+v, %v", got, err)
	}
}

func TestAuthenticateClient(t *testing.T) {
	fixture := newAppSvcFixture(t)
	app := appSvcTestApplication(t, "client-app", domain.ClientConfidential, domain.AuthMethodBasic, false)
	fixture.apps.apps[app.AppID()] = app
	fixture.secrets.secrets = []domain.AppSecret{{
		ID: "secret-1", AppID: app.AppID(), Status: domain.SecretActive,
		SecretHash: crypto.HashAppSecret("correct-secret", "test-pepper"),
	}}
	if got, err := fixture.svc.AuthenticateClient(context.Background(), app.AppID(), "correct-secret", string(domain.AuthMethodBasic)); err != nil || got.AppID() != app.AppID() {
		t.Fatalf("valid client authentication = %+v, %v", got, err)
	}
	if _, err := fixture.svc.AuthenticateClient(context.Background(), app.AppID(), "wrong-secret", string(domain.AuthMethodBasic)); !errors.Is(err, domain.ErrInvalidClient) {
		t.Fatalf("wrong secret err = %v, want invalid client", err)
	}
	if _, err := fixture.svc.AuthenticateClient(context.Background(), app.AppID(), "correct-secret", string(domain.AuthMethodPost)); !errors.Is(err, domain.ErrInvalidClient) {
		t.Fatalf("wrong auth method err = %v, want invalid client", err)
	}
	if _, err := fixture.svc.AuthenticateClient(context.Background(), "019b0000-0000-7000-8000-000000000999", "secret", "client_secret_basic"); !errors.Is(err, domain.ErrInvalidClient) {
		t.Fatalf("unknown client err = %v, want invalid client", err)
	}

	public := appSvcTestApplication(t, "public-app", domain.ClientPublic, domain.AuthMethodNone, false)
	fixture.apps.apps[public.AppID()] = public
	if got, err := fixture.svc.AuthenticateClient(context.Background(), public.AppID(), "", "none"); err != nil || got.Slug() != "public-app" {
		t.Fatalf("public client authentication = %+v, %v", got, err)
	}
	if _, err := fixture.svc.AuthenticateClient(context.Background(), public.AppID(), "unexpected", "none"); !errors.Is(err, domain.ErrInvalidClient) {
		t.Fatalf("public client with secret err = %v, want invalid client", err)
	}
}

func TestUpdateClient(t *testing.T) {
	fixture := newAppSvcFixture(t)
	app := appSvcTestApplication(t, "client-app", domain.ClientConfidential, domain.AuthMethodBasic, false).RecordCreated(appSvcTestNow)
	fixture.apps.apps[app.AppID()] = app
	updated, err := fixture.svc.UpdateClient(context.Background(), UpdateClientInput{
		AppID: app.AppID(), Name: "Renamed", AllowedGrantTypes: []string{"authorization_code"},
		RedirectURIs: []string{appSvcTestRedirect}, AllowedScopes: []string{"openid"},
		Branding: domain.Branding{DisplayName: "Renamed"}, ActorUserID: appSvcTestUserID,
	})
	if err != nil {
		t.Fatalf("UpdateClient: %v", err)
	}
	if updated.Name() != "Renamed" || updated.TokenEndpointAuthMethod() != domain.AuthMethodBasic {
		t.Fatalf("updated = %+v", updated)
	}
	if _, err := fixture.svc.UpdateClient(context.Background(), UpdateClientInput{AppID: "019b0000-0000-7000-8000-000000000999", Name: "x"}); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("missing app err = %v, want not found", err)
	}
}

func TestSetApplicationStatus(t *testing.T) {
	fixture := newAppSvcFixture(t)
	app := appSvcTestApplication(t, "client-app", domain.ClientConfidential, domain.AuthMethodBasic, false)
	fixture.apps.apps[app.AppID()] = app
	disabled, err := fixture.svc.SetApplicationStatus(context.Background(), app.AppID(), domain.StatusDisabled, appSvcTestUserID)
	if err != nil || disabled.Status() != domain.StatusDisabled {
		t.Fatalf("disable = %+v, %v", disabled, err)
	}
	enabled, err := fixture.svc.SetApplicationStatus(context.Background(), app.AppID(), domain.StatusActive, appSvcTestUserID)
	if err != nil || enabled.Status() != domain.StatusActive {
		t.Fatalf("enable = %+v, %v", enabled, err)
	}
	if _, err := fixture.svc.SetApplicationStatus(context.Background(), app.AppID(), domain.Status("bogus"), ""); !errors.Is(err, domain.ErrInvalidState) {
		t.Fatalf("invalid status err = %v, want invalid state", err)
	}
	system := appSvcTestApplication(t, "system-app", domain.ClientConfidential, domain.AuthMethodBasic, true)
	fixture.apps.apps[system.AppID()] = system
	if _, err := fixture.svc.SetApplicationStatus(context.Background(), system.AppID(), domain.StatusDisabled, ""); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("system status change err = %v, want forbidden", err)
	}
}

func TestCreateRequest(t *testing.T) {
	fixture := newAppSvcFixture(t)
	request, err := fixture.svc.CreateRequest(context.Background(), CreateRequestInput{
		ApplicantUserID: appSvcTestUserID, Name: "Requested App", Slug: "requested-app",
		RedirectURIs: []string{appSvcTestRedirect}, AllowedGrantTypes: []string{"authorization_code"},
		AllowedScopes: []string{"openid"}, PermissionCatalog: []byte(`{}`),
	})
	if err != nil {
		t.Fatalf("CreateRequest: %v", err)
	}
	if request.Status() != domain.RequestPendingReview || fixture.requests.requests[request.ID()].ID() != request.ID() {
		t.Fatalf("request = %+v", request)
	}
	if len(fixture.audit.events) == 0 || fixture.audit.events[0].Action != "application_request.created" {
		t.Fatalf("audit events = %+v", fixture.audit.events)
	}

	existing := appSvcTestApplication(t, "requested-app", domain.ClientConfidential, domain.AuthMethodBasic, false)
	fixture.apps.apps[existing.AppID()] = existing
	if _, err := fixture.svc.CreateRequest(context.Background(), CreateRequestInput{
		ApplicantUserID: appSvcTestUserID, Name: "Requested App", Slug: "requested-app",
		RedirectURIs: []string{appSvcTestRedirect}, AllowedGrantTypes: []string{"authorization_code"},
		AllowedScopes: []string{"openid"}, PermissionCatalog: []byte(`{}`),
	}); !errors.Is(err, domain.ErrAlreadyExists) {
		t.Fatalf("duplicate slug err = %v, want already exists", err)
	}
	if _, err := fixture.svc.CreateRequest(context.Background(), CreateRequestInput{
		ApplicantUserID: appSvcTestUserID, Name: "Requested App", Slug: "requested-app",
		PermissionCatalog: []byte(`{"permissions":[]`),
	}); err == nil {
		t.Fatal("invalid catalog JSON must be rejected")
	}
}

func TestApproveRequestCreatesApplicationAndCatalog(t *testing.T) {
	fixture := newAppSvcFixture(t)
	request := appSvcTestRequest(t, appSvcTestRequestID, appSvcTestUserID, "requested-app", domain.RequestPendingReview)
	fixture.requests.requests[request.ID()] = request
	result, err := fixture.svc.ApproveRequest(context.Background(), ApproveRequestInput{
		RequestID: request.ID(), ReviewerUserID: appSvcTestReviewerID,
	})
	if err != nil {
		t.Fatalf("ApproveRequest: %v", err)
	}
	if result.Request.Status() != domain.RequestApproved || result.App.AppID() == "" || result.Secret == "" {
		t.Fatalf("approve result = %+v", result)
	}
	if result.Request.CreatedAppID() != result.App.AppID() {
		t.Fatalf("created app id = %q, want %q", result.Request.CreatedAppID(), result.App.AppID())
	}
	if len(fixture.catalog.resourceTypes) != 1 || fixture.catalog.resourceTypes[0].Key != "workflow" {
		t.Fatalf("resource types = %+v", fixture.catalog.resourceTypes)
	}
	if len(fixture.catalog.permissions) != 1 || fixture.catalog.permissions[0].Action != "read" {
		t.Fatalf("permissions = %+v", fixture.catalog.permissions)
	}
	actions := map[string]bool{}
	for _, event := range fixture.audit.events {
		actions[event.Action] = true
	}
	for _, want := range []string{"application.created", "application_request.approved", "application.resource_type.registered", "application.permission.registered"} {
		if !actions[want] {
			t.Fatalf("missing audit action %q in %v", want, actions)
		}
	}
}

func TestApproveRequestAuthorizationAndValidation(t *testing.T) {
	fixture := newAppSvcFixture(t)
	request := appSvcTestRequest(t, appSvcTestRequestID, appSvcTestUserID, "requested-app", domain.RequestPendingReview)
	fixture.requests.requests[request.ID()] = request
	if _, err := fixture.svc.ApproveRequest(context.Background(), ApproveRequestInput{RequestID: request.ID(), ReviewerUserID: appSvcTestUserID}); !errors.Is(err, domain.ErrSelfReview) {
		t.Fatalf("self review err = %v, want ErrSelfReview", err)
	}
	fixture.reviewers.admin = false
	if _, err := fixture.svc.ApproveRequest(context.Background(), ApproveRequestInput{RequestID: request.ID(), ReviewerUserID: appSvcTestReviewerID}); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("non-admin review err = %v, want ErrForbidden", err)
	}
	fixture.reviewers.admin = true
	if _, err := fixture.svc.ApproveRequest(context.Background(), ApproveRequestInput{RequestID: request.ID()}); err == nil {
		t.Fatal("missing reviewer must be rejected")
	}
	approved, err := request.Approve(appSvcTestReviewerID, appSvcTestAppID, appSvcTestNow)
	if err != nil {
		t.Fatalf("approve request: %v", err)
	}
	fixture.requests.requests[request.ID()] = approved
	if _, err := fixture.svc.ApproveRequest(context.Background(), ApproveRequestInput{RequestID: request.ID(), ReviewerUserID: appSvcTestReviewerID}); err == nil {
		t.Fatal("already approved request must be rejected")
	}
	if _, err := fixture.svc.ApproveRequest(context.Background(), ApproveRequestInput{RequestID: "019b0000-0000-7000-8000-000000000999", ReviewerUserID: appSvcTestReviewerID}); !errors.Is(err, domain.ErrRequestNotFound) {
		t.Fatalf("missing request err = %v, want ErrRequestNotFound", err)
	}
	deniedAudit := false
	for _, event := range fixture.audit.events {
		if event.Action == "application_request.review_denied" {
			deniedAudit = true
		}
	}
	if !deniedAudit {
		t.Fatal("denied reviews must be audited")
	}
}

func TestRejectRequest(t *testing.T) {
	fixture := newAppSvcFixture(t)
	request := appSvcTestRequest(t, appSvcTestRequestID, appSvcTestUserID, "requested-app", domain.RequestPendingReview)
	fixture.requests.requests[request.ID()] = request
	if err := fixture.svc.RejectRequest(context.Background(), RejectRequestInput{RequestID: request.ID(), ReviewerUserID: appSvcTestReviewerID, Reason: " "}); err == nil {
		t.Fatal("blank reason must be rejected")
	}
	if err := fixture.svc.RejectRequest(context.Background(), RejectRequestInput{RequestID: request.ID(), ReviewerUserID: appSvcTestReviewerID, Reason: "not eligible"}); err != nil {
		t.Fatalf("RejectRequest: %v", err)
	}
	stored := fixture.requests.requests[request.ID()]
	if stored.Status() != domain.RequestRejected || stored.RejectReason() != "not eligible" {
		t.Fatalf("stored request = %+v", stored)
	}
	if err := fixture.svc.RejectRequest(context.Background(), RejectRequestInput{RequestID: request.ID(), ReviewerUserID: appSvcTestReviewerID, Reason: "again"}); err == nil {
		t.Fatal("already rejected request must be rejected")
	}
}

func TestListAndGetRequests(t *testing.T) {
	fixture := newAppSvcFixture(t)
	fixture.requests.requests[appSvcTestRequestID] = appSvcTestRequest(t, appSvcTestRequestID, appSvcTestUserID, "requested-app", domain.RequestPendingReview)
	if got, err := fixture.svc.GetRequest(context.Background(), appSvcTestRequestID); err != nil || got.ID() != appSvcTestRequestID {
		t.Fatalf("GetRequest = %+v, %v", got, err)
	}
	if _, err := fixture.svc.GetRequest(context.Background(), "not-a-uuid"); !errors.Is(err, domain.ErrRequestNotFound) {
		t.Fatalf("invalid request id err = %v, want ErrRequestNotFound", err)
	}
	if _, _, err := fixture.svc.ListRequestsPage(context.Background(), domain.RequestPendingReview, 0, -1); err != nil {
		t.Fatalf("ListRequestsPage: %v", err)
	}
	if fixture.requests.listLimit != 20 || fixture.requests.listOffset != 0 {
		t.Fatalf("ListRequestsPage paging limit=%d offset=%d", fixture.requests.listLimit, fixture.requests.listOffset)
	}
	if _, _, err := fixture.svc.ListRequestsPage(context.Background(), domain.RequestStatus("bogus"), 0, 0); err == nil {
		t.Fatal("invalid request status must be rejected")
	}
	if _, err := fixture.svc.ListRequests(context.Background(), domain.RequestPendingReview, 1000, -1); err != nil {
		t.Fatalf("ListRequests: %v", err)
	}
	if fixture.requests.listLimit != 200 || fixture.requests.listOffset != 0 {
		t.Fatalf("ListRequests paging limit=%d offset=%d", fixture.requests.listLimit, fixture.requests.listOffset)
	}
}

func TestApplicationSecretLifecycle(t *testing.T) {
	fixture := newAppSvcFixture(t)
	app := appSvcTestApplication(t, "client-app", domain.ClientConfidential, domain.AuthMethodBasic, false)
	fixture.apps.apps[app.AppID()] = app
	created, err := fixture.svc.CreateSecret(context.Background(), app.AppID(), appSvcTestUserID)
	if err != nil {
		t.Fatalf("CreateSecret: %v", err)
	}
	if created.RawSecret == "" || created.Secret.SecretPrefix == "" || len(fixture.secrets.secrets) != 1 {
		t.Fatalf("created secret = %+v", created)
	}
	if !crypto.VerifyAppSecret(created.RawSecret, fixture.secrets.secrets[0].SecretHash, "test-pepper") {
		t.Fatal("created secret hash does not verify raw secret")
	}
	view, err := fixture.svc.ListSecrets(context.Background(), app.AppID())
	if err != nil || len(view) != 1 || view[0].ID != created.Secret.ID {
		t.Fatalf("ListSecrets = %+v, %v", view, err)
	}
	if err := fixture.svc.RetireSecret(context.Background(), app.AppID(), created.Secret.ID, appSvcTestUserID); err != nil {
		t.Fatalf("RetireSecret: %v", err)
	}
	if fixture.secrets.secrets[0].Status != domain.SecretRetired {
		t.Fatalf("retired status = %q", fixture.secrets.secrets[0].Status)
	}
	if err := fixture.svc.RetireSecret(context.Background(), app.AppID(), created.Secret.ID, appSvcTestUserID); err == nil {
		t.Fatal("retiring a non-active secret must be rejected")
	}
	if err := fixture.svc.RevokeSecret(context.Background(), app.AppID(), created.Secret.ID, appSvcTestUserID); err != nil {
		t.Fatalf("RevokeSecret: %v", err)
	}
	if fixture.secrets.secrets[0].Status != domain.SecretRevoked {
		t.Fatalf("revoked status = %q", fixture.secrets.secrets[0].Status)
	}
	// Revoking an already revoked secret is idempotent and must not write more events.
	before := len(fixture.audit.events)
	if err := fixture.svc.RevokeSecret(context.Background(), app.AppID(), created.Secret.ID, appSvcTestUserID); err != nil {
		t.Fatalf("idempotent RevokeSecret: %v", err)
	}
	if len(fixture.audit.events) != before {
		t.Fatalf("idempotent revoke wrote %d audit events", len(fixture.audit.events)-before)
	}

	public := appSvcTestApplication(t, "public-app", domain.ClientPublic, domain.AuthMethodNone, false)
	fixture.apps.apps[public.AppID()] = public
	if _, err := fixture.svc.CreateSecret(context.Background(), public.AppID(), ""); err == nil {
		t.Fatal("public application must not get a secret")
	}
}

func TestApplicationRegisterCatalog(t *testing.T) {
	fixture := newAppSvcFixture(t)
	app := appSvcTestApplication(t, "client-app", domain.ClientConfidential, domain.AuthMethodBasic, false)
	fixture.apps.apps[app.AppID()] = app
	resourceType, err := fixture.svc.RegisterResourceType(context.Background(), RegisterResourceTypeInput{
		AppID: app.AppID(), Key: "workflow", Description: "Workflows", ActorUserID: appSvcTestUserID,
	})
	if err != nil || resourceType.Key != "workflow" {
		t.Fatalf("RegisterResourceType = %+v, %v", resourceType, err)
	}
	if _, err := fixture.svc.RegisterResourceType(context.Background(), RegisterResourceTypeInput{AppID: app.AppID(), Key: "workflow"}); !errors.Is(err, domain.ErrAlreadyExists) {
		t.Fatalf("duplicate resource type err = %v, want ErrAlreadyExists", err)
	}
	if _, err := fixture.svc.RegisterResourceType(context.Background(), RegisterResourceTypeInput{AppID: app.AppID(), Key: "Bad-Key"}); !errors.Is(err, domain.ErrInvalidCatalog) {
		t.Fatalf("invalid key err = %v, want ErrInvalidCatalog", err)
	}
	permission, err := fixture.svc.RegisterPermission(context.Background(), RegisterPermissionInput{
		AppID: app.AppID(), ResourceKey: "workflow", Action: "read", Description: "Read workflows",
		ActorUserID: appSvcTestUserID,
	})
	if err != nil || permission.PermissionKey != "client-app.workflow.read" || permission.ResourceType != "client-app.workflow" {
		t.Fatalf("RegisterPermission = %+v, %v", permission, err)
	}
	if _, err := fixture.svc.RegisterPermission(context.Background(), RegisterPermissionInput{AppID: app.AppID(), ResourceKey: "workflow", Action: "read"}); !errors.Is(err, domain.ErrAlreadyExists) {
		t.Fatalf("duplicate permission err = %v, want ErrAlreadyExists", err)
	}
	if _, err := fixture.svc.RegisterPermission(context.Background(), RegisterPermissionInput{AppID: app.AppID(), ResourceKey: "missing", Action: "read"}); !errors.Is(err, domain.ErrInvalidCatalog) {
		t.Fatalf("missing resource err = %v, want ErrInvalidCatalog", err)
	}

	system := appSvcTestApplication(t, "system-app", domain.ClientConfidential, domain.AuthMethodBasic, true)
	fixture.apps.apps[system.AppID()] = system
	if _, err := fixture.svc.RegisterResourceType(context.Background(), RegisterResourceTypeInput{AppID: system.AppID(), Key: "workflow"}); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("system resource type err = %v, want ErrForbidden", err)
	}
	if _, err := fixture.svc.RegisterPermission(context.Background(), RegisterPermissionInput{AppID: system.AppID(), ResourceKey: "workflow", Action: "read"}); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("system permission err = %v, want ErrForbidden", err)
	}
}

func TestListApplicationEvents(t *testing.T) {
	fixture := newAppSvcFixture(t)
	fixture.history.records = []domain.EventHistoryRecord{{EventID: "event-1", AggregateType: "application", AggregateID: appSvcTestAppID}}
	records, total, err := fixture.svc.ListApplicationEvents(context.Background(), appSvcTestAppID, " created ", 1000, -1)
	if err != nil || len(records) != 1 || total != 1 {
		t.Fatalf("ListApplicationEvents = %d/%d, %v", len(records), total, err)
	}
	if fixture.history.aggregateType != "application" || fixture.history.aggregateID != appSvcTestAppID || fixture.history.eventType != "created" {
		t.Fatalf("history args type=%q id=%q event=%q", fixture.history.aggregateType, fixture.history.aggregateID, fixture.history.eventType)
	}
	if fixture.history.limit != 100 || fixture.history.offset != 0 {
		t.Fatalf("history paging limit=%d offset=%d", fixture.history.limit, fixture.history.offset)
	}
	if _, _, err := fixture.svc.ListApplicationEvents(context.Background(), "not-a-uuid", "", 0, 0); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("invalid app id err = %v, want not found", err)
	}
	if _, _, err := fixture.svc.ListAggregateEvents(context.Background(), "application", "not-a-uuid", "", 0, 0); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("invalid aggregate id err = %v, want not found", err)
	}
}

func TestApplicationDTOFromIncludesOptionalFields(t *testing.T) {
	app := appSvcTestApplication(t, "client-app", domain.ClientConfidential, domain.AuthMethodBasic, false)
	dto := ApplicationDTOFrom(app)
	if dto.AppID != app.AppID() || dto.ClientType == nil || *dto.ClientType != "confidential" ||
		dto.TokenEndpointAuthMethod == nil || dto.CreatedByUserID != nil {
		t.Fatalf("dto = %+v", dto)
	}
	if dto.IsSystem || dto.Status != "active" || len(dto.AllowedScopes) != 2 {
		t.Fatalf("dto = %+v", dto)
	}
}
