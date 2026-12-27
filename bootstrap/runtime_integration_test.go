// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM bootstrap/runtime_integration_test
// +----------------------------------------------------------------------
package bootstrap

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"sync"
	"testing"
	"time"

	applicationdomain "github.com/darkerjoe/lioniam/application/domain"
	applicationinfra "github.com/darkerjoe/lioniam/application/infra"
	applicationprojection "github.com/darkerjoe/lioniam/application/projection"
	applicationservice "github.com/darkerjoe/lioniam/application/service"
	auditdomain "github.com/darkerjoe/lioniam/audit/domain"
	authzinfra "github.com/darkerjoe/lioniam/authz/infra"
	identityservice "github.com/darkerjoe/lioniam/identity/service"
	oauthservice "github.com/darkerjoe/lioniam/oauth/service"
	"github.com/darkerjoe/lioniam/platform/config"
	"github.com/darkerjoe/lioniam/platform/crypto"
	"github.com/darkerjoe/lioniam/platform/ids"
	tenancyservice "github.com/darkerjoe/lioniam/tenancy/service"
)

func TestRuntimeAuthorizationAndGrantsIntegration(t *testing.T) {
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
	member, err := app.Auth.BootstrapActiveUser(ctx, "runtime-member-"+suffix+"@example.com", "Member", "valid password 123")
	if err != nil {
		t.Fatalf("create member: %v", err)
	}
	tenantAdmin, err := app.Auth.BootstrapActiveUser(ctx, "runtime-admin-"+suffix+"@example.com", "Tenant Admin", "valid password 123")
	if err != nil {
		t.Fatalf("create tenant admin: %v", err)
	}
	platformAdmin, err := app.Auth.BootstrapActiveUser(ctx, "runtime-platform-"+suffix+"@example.com", "Platform Admin", "valid password 123")
	if err != nil {
		t.Fatalf("create platform admin: %v", err)
	}
	tenantA, err := app.Tenancy.CreateTenant(ctx, tenancyservice.CreateTenantInput{Name: "Runtime A", Slug: "runtime-a-" + suffix})
	if err != nil {
		t.Fatalf("create tenant A: %v", err)
	}
	tenantB, err := app.Tenancy.CreateTenant(ctx, tenancyservice.CreateTenantInput{Name: "Runtime B", Slug: "runtime-b-" + suffix})
	if err != nil {
		t.Fatalf("create tenant B: %v", err)
	}
	now := time.Now().UTC()
	if err := app.Tenancy.JoinTenant(ctx, tenantA.ID(), member.ID(), now); err != nil {
		t.Fatalf("join member: %v", err)
	}
	if err := app.Tenancy.JoinTenant(ctx, tenantA.ID(), tenantAdmin.ID(), now); err != nil {
		t.Fatalf("join tenant admin: %v", err)
	}
	if err := app.Authz.AssignRoleByCode(ctx, tenantA.ID(), tenantAdmin.ID(), "tenant_admin", ""); err != nil {
		t.Fatalf("assign tenant admin role: %v", err)
	}
	if err := authzinfra.NewPlatformAdminStore(app.DB).Grant(ctx, platformAdmin.ID(), ""); err != nil {
		t.Fatalf("grant platform admin: %v", err)
	}

	redirectURI := "https://runtime-user.example.com/callback"
	userClient, _, err := app.Apps.Create(ctx, applicationservice.CreateInput{
		Name: "Runtime User Client", Slug: "runtime-user-" + suffix, ClientType: applicationdomain.ClientPublic,
		TokenEndpointAuthMethod: applicationdomain.AuthMethodNone,
		AllowedGrantTypes:       []string{"authorization_code"},
		RedirectURIs:            []string{redirectURI}, AllowedScopes: []string{"iam.runtime", "iam.admin"},
	})
	if err != nil {
		t.Fatalf("create user client: %v", err)
	}
	serviceApp, serviceSecret, err := app.Apps.Create(ctx, applicationservice.CreateInput{
		Name: "Runtime Service", Slug: "runtime-svc-" + suffix, ClientType: applicationdomain.ClientConfidential,
		TokenEndpointAuthMethod: applicationdomain.AuthMethodPost,
		AllowedGrantTypes:       []string{"client_credentials"}, AllowedScopes: []string{"iam.runtime"},
	})
	if err != nil {
		t.Fatalf("create service app: %v", err)
	}
	if _, err := app.Apps.RegisterResourceType(ctx, applicationservice.RegisterResourceTypeInput{AppID: serviceApp.AppID(), Key: "widget"}); err != nil {
		t.Fatalf("register resource type: %v", err)
	}
	if _, err := app.Apps.RegisterPermission(ctx, applicationservice.RegisterPermissionInput{AppID: serviceApp.AppID(), ResourceKey: "widget", Action: "read"}); err != nil {
		t.Fatalf("register permission: %v", err)
	}
	resourceType := serviceApp.Slug() + ".widget"
	permissionKey := resourceType + ".read"
	servicePermission, err := app.Apps.FindPermission(ctx, permissionKey)
	if err != nil {
		t.Fatalf("find service permission: %v", err)
	}

	verifier := "runtime-pkce-verifier-0123456789abcdefghijklmnopqrstuvwxyz"
	memberToken := issueUserAccessToken(t, app, member.Email(), "valid password 123", userClient.AppID(), redirectURI, verifier)
	adminToken := issueUserAccessToken(t, app, tenantAdmin.Email(), "valid password 123", userClient.AppID(), redirectURI, verifier)
	platformToken := issueUserAccessToken(t, app, platformAdmin.Email(), "valid password 123", userClient.AppID(), redirectURI, verifier)
	serviceToken, err := app.OAuthSvc.Token(ctx, oauthservice.TokenInput{
		GrantType: "client_credentials", ClientID: serviceApp.AppID(), ClientSecret: serviceSecret,
		ClientAuthMethod: "client_secret_post", Scope: "iam.runtime",
	})
	if err != nil {
		t.Fatalf("issue service token: %v", err)
	}
	serviceAccessToken := serviceToken.AccessToken
	memberAdminToken := issueUserAccessTokenWithScope(t, app, member.Email(), "valid password 123", userClient.AppID(), redirectURI, verifier, "iam.admin")
	tenantAdminAdminToken := issueUserAccessTokenWithScope(t, app, tenantAdmin.Email(), "valid password 123", userClient.AppID(), redirectURI, verifier, "iam.admin")
	platformAdminAdminToken := issueUserAccessTokenWithScope(t, app, platformAdmin.Email(), "valid password 123", userClient.AppID(), redirectURI, verifier, "iam.admin")

	server := httptest.NewServer(app.Handler)
	defer server.Close()

	status, payload := apiJSON(t, http.MethodPost, server.URL+"/v1/principals/resolve", memberToken, map[string]any{})
	if status != http.StatusOK {
		t.Fatalf("resolve status = %d payload=%v", status, payload)
	}
	principal := dataObject(t, payload)
	if principal["platform_admin"] != false || !containsAny(principal["tenant_ids"], tenantA.ID()) || principal["home_tenant_id"] != tenantA.ID() {
		t.Fatalf("unexpected principal: %+v", principal)
	}
	status, _ = apiJSON(t, http.MethodPost, server.URL+"/v1/principals/resolve", memberToken, map[string]any{"tenant_id": tenantB.ID()})
	if status != http.StatusForbidden {
		t.Fatalf("resolve non-member tenant status = %d, want 403", status)
	}
	status, _ = apiJSON(t, http.MethodPost, server.URL+"/v1/principals/resolve", platformToken, map[string]any{"tenant_id": tenantB.ID()})
	if status != http.StatusOK {
		t.Fatalf("platform admin resolve tenant B status = %d, want 200", status)
	}

	status, payload = apiJSON(t, http.MethodPost, server.URL+"/v1/authz/authorize", memberToken, map[string]any{
		"tenant_id": tenantA.ID(), "resource": map[string]any{"type": "iam.member", "id": "member-1"}, "action": "iam.member.manage",
	})
	if status != http.StatusOK {
		t.Fatalf("member authorize status = %d payload=%v", status, payload)
	}
	decision := dataObject(t, payload)
	if decision["allow"] != false || decision["reason"] != "no_matching_policy" {
		t.Fatalf("unexpected member decision: %+v", decision)
	}
	status, payload = apiJSON(t, http.MethodPost, server.URL+"/v1/authz/authorize", adminToken, map[string]any{
		"tenant_id": tenantA.ID(), "resource": map[string]any{"type": "iam.member", "id": "member-1"}, "action": "iam.member.manage",
	})
	if status != http.StatusOK {
		t.Fatalf("tenant admin authorize status = %d", status)
	}
	decision = dataObject(t, payload)
	if decision["allow"] != true || decision["reason"] != "role_permission" {
		t.Fatalf("unexpected tenant admin decision: %+v", decision)
	}
	if _, ok := decision["fields"].(map[string]any); !ok {
		t.Fatalf("allow decision should include fields: %+v", decision)
	}
	status, payload = apiJSON(t, http.MethodPost, server.URL+"/v1/authz/authorize", platformToken, map[string]any{
		"tenant_id": tenantB.ID(), "resource": map[string]any{"type": "iam.member", "id": "member-1"}, "action": "iam.member.manage",
	})
	if status != http.StatusOK {
		t.Fatalf("platform admin authorize status = %d", status)
	}
	decision = dataObject(t, payload)
	if decision["allow"] != true || decision["reason"] != "platform_admin" {
		t.Fatalf("unexpected platform admin decision: %+v", decision)
	}
	status, payload = apiJSON(t, http.MethodPost, server.URL+"/v1/authz/authorize", memberToken, map[string]any{
		"tenant_id": tenantA.ID(), "resource": map[string]any{"type": "iam.member", "id": "member-1"}, "action": "iam.unknown.action",
	})
	if status != http.StatusOK || dataObject(t, payload)["reason"] != "unknown_permission" {
		t.Fatalf("unknown permission should deny: status=%d payload=%v", status, payload)
	}
	status, payload = apiJSON(t, http.MethodPost, server.URL+"/v1/authz/authorize", memberToken, map[string]any{
		"tenant_id": tenantA.ID(), "resource": map[string]any{"type": "other.type", "id": "member-1"}, "action": "iam.member.manage",
	})
	if status != http.StatusOK || dataObject(t, payload)["reason"] != "resource_type_mismatch" {
		t.Fatalf("resource type mismatch should deny: status=%d payload=%v", status, payload)
	}
	status, payload = apiJSON(t, http.MethodPost, server.URL+"/v1/authz/authorize", memberToken, map[string]any{
		"tenant_id": tenantB.ID(), "resource": map[string]any{"type": "iam.member", "id": "member-1"}, "action": "iam.member.manage",
	})
	if status != http.StatusOK || dataObject(t, payload)["reason"] != "tenant_mismatch" {
		t.Fatalf("tenant mismatch should deny: status=%d payload=%v", status, payload)
	}
	status, payload = apiJSON(t, http.MethodPost, server.URL+"/v1/authz/authorize:batch", adminToken, map[string]any{
		"requests": []any{
			map[string]any{"tenant_id": tenantA.ID(), "resource": map[string]any{"type": "iam.member", "id": "m1"}, "action": "iam.member.manage"},
			map[string]any{"tenant_id": tenantA.ID(), "resource": map[string]any{"type": resourceType, "id": "w1"}, "action": permissionKey},
		},
	})
	if status != http.StatusOK {
		t.Fatalf("batch status = %d payload=%v", status, payload)
	}
	decisions, ok := dataObject(t, payload)["decisions"].([]any)
	if !ok || len(decisions) != 2 {
		t.Fatalf("unexpected batch decisions: %+v", payload)
	}
	if decisions[0].(map[string]any)["allow"] != true || decisions[1].(map[string]any)["allow"] != false {
		t.Fatalf("unexpected batch outcomes: %+v", decisions)
	}

	// 100 条混合 allow/deny 的 batch：内部并发执行后仍需保持请求顺序。
	largeBatch := make([]any, 100)
	for i := range largeBatch {
		if i%2 == 0 {
			largeBatch[i] = map[string]any{
				"tenant_id": tenantA.ID(), "resource": map[string]any{"type": "iam.member", "id": "m1"}, "action": "iam.member.manage",
			}
		} else {
			largeBatch[i] = map[string]any{
				"tenant_id": tenantA.ID(), "resource": map[string]any{"type": "iam.member", "id": "m1"}, "action": "unknown.action",
			}
		}
	}
	status, payload = apiJSON(t, http.MethodPost, server.URL+"/v1/authz/authorize:batch", adminToken, map[string]any{"requests": largeBatch})
	if status != http.StatusOK {
		t.Fatalf("large batch status = %d payload=%v", status, payload)
	}
	largeDecisions, ok := dataObject(t, payload)["decisions"].([]any)
	if !ok || len(largeDecisions) != 100 {
		t.Fatalf("unexpected large batch decisions: %+v", payload)
	}
	for i, item := range largeDecisions {
		decision := item.(map[string]any)
		wantAllow := i%2 == 0
		if decision["allow"] != wantAllow {
			t.Fatalf("large batch decision %d allow = %v, want %v: %+v", i, decision["allow"], wantAllow, decision)
		}
		if !wantAllow && decision["reason"] != "unknown_permission" {
			t.Fatalf("large batch decision %d reason = %v, want unknown_permission", i, decision["reason"])
		}
	}

	status, payload = apiJSON(t, http.MethodGet, server.URL+"/v1/admin/me", tenantAdminAdminToken, nil)
	if status != http.StatusOK {
		t.Fatalf("tenant admin me status = %d payload=%v", status, payload)
	}
	adminMe := dataObject(t, payload)
	if adminMe["platform_admin"] != false || len(adminMe["tenants"].([]any)) != 1 {
		t.Fatalf("unexpected tenant admin context: %+v", adminMe)
	}
	tenantEntry := tenantEntryFor(adminMe["tenants"], tenantA.ID())
	if tenantEntry == nil || !containsAny(tenantEntry["permissions"], "iam.role.manage") {
		t.Fatalf("tenant admin should have tenant role permissions: %+v", tenantEntry)
	}
	status, _ = apiJSON(t, http.MethodGet, server.URL+"/v1/admin/me", memberAdminToken, nil)
	if status != http.StatusForbidden {
		t.Fatalf("non-admin me status = %d, want 403", status)
	}
	status, payload = apiJSON(t, http.MethodGet, server.URL+"/v1/admin/me", platformAdminAdminToken, nil)
	if status != http.StatusOK {
		t.Fatalf("platform admin me status = %d payload=%v", status, payload)
	}
	platformMe := dataObject(t, payload)
	if platformMe["platform_admin"] != true || len(platformMe["tenants"].([]any)) < 2 || tenantEntryFor(platformMe["tenants"], tenantB.ID()) == nil {
		t.Fatalf("unexpected platform admin context: %+v", platformMe)
	}

	rolesURL := server.URL + "/v1/admin/tenants/" + tenantA.ID() + "/roles"
	status, payload = apiJSON(t, http.MethodGet, rolesURL, tenantAdminAdminToken, nil)
	if status != http.StatusOK {
		t.Fatalf("role list status = %d payload=%v", status, payload)
	}
	if _, ok := payload["meta"].(map[string]any); !ok {
		t.Fatalf("role list missing pagination meta: %+v", payload)
	}
	status, payload = apiJSON(t, http.MethodPost, rolesURL, tenantAdminAdminToken, map[string]any{
		"code": "reviewer_" + suffix, "name": "Runtime Reviewer", "permission_ids": []string{servicePermission.ID},
	})
	if status != http.StatusOK {
		t.Fatalf("create custom role status = %d payload=%v", status, payload)
	}
	customRole := dataObject(t, payload)
	customRoleID, _ := customRole["id"].(string)
	if customRoleID == "" || customRole["is_system"] != false || !containsAny(customRole["permission_ids"], servicePermission.ID) {
		t.Fatalf("unexpected custom role: %+v", customRole)
	}
	iamPermission, err := app.Apps.FindPermission(ctx, "iam.member.manage")
	if err != nil {
		t.Fatalf("find iam permission: %v", err)
	}
	status, _ = apiJSON(t, http.MethodPost, rolesURL, tenantAdminAdminToken, map[string]any{
		"code": "bad_" + suffix, "name": "Bad Role", "permission_ids": []string{iamPermission.ID},
	})
	if status != http.StatusForbidden {
		t.Fatalf("custom role with iam permission status = %d, want 403", status)
	}
	systemRole, err := app.Authz.FindRoleByCode(ctx, tenantA.ID(), "tenant_admin")
	if err != nil {
		t.Fatalf("find system role: %v", err)
	}
	status, _ = apiJSON(t, http.MethodPatch, rolesURL+"/"+systemRole.ID, tenantAdminAdminToken, map[string]any{"name": "Renamed"})
	if status != http.StatusForbidden {
		t.Fatalf("system role update status = %d, want 403", status)
	}
	bindingsURL := server.URL + "/v1/admin/tenants/" + tenantA.ID() + "/role-bindings"
	status, payload = apiJSON(t, http.MethodPost, bindingsURL, tenantAdminAdminToken, map[string]any{
		"subject_type": "user", "subject_id": member.ID(), "role_id": customRoleID,
	})
	if status != http.StatusOK {
		t.Fatalf("create role binding status = %d payload=%v", status, payload)
	}
	binding := dataObject(t, payload)
	bindingID, _ := binding["id"].(string)
	if bindingID == "" {
		t.Fatalf("binding id missing: %+v", binding)
	}
	status, payload = apiJSON(t, http.MethodPost, server.URL+"/v1/authz/authorize", memberToken, map[string]any{
		"tenant_id": tenantA.ID(), "resource": map[string]any{"type": resourceType, "id": "role-widget"}, "action": permissionKey,
	})
	if status != http.StatusOK || dataObject(t, payload)["allow"] != true || dataObject(t, payload)["reason"] != "role_permission" {
		t.Fatalf("custom role permission should allow: status=%d payload=%v", status, payload)
	}
	status, payload = apiJSON(t, http.MethodGet, bindingsURL+"?subject_id="+url.QueryEscape(member.ID()), tenantAdminAdminToken, nil)
	if status != http.StatusOK {
		t.Fatalf("list role bindings status = %d payload=%v", status, payload)
	}
	if bindings, ok := payload["data"].([]any); !ok || len(bindings) < 1 {
		t.Fatalf("expected custom role binding: %+v", payload)
	}
	status, payload = apiJSON(t, http.MethodDelete, bindingsURL+"/"+bindingID, tenantAdminAdminToken, nil)
	if status != http.StatusOK {
		t.Fatalf("delete role binding status = %d payload=%v", status, payload)
	}
	status, payload = apiJSON(t, http.MethodPost, server.URL+"/v1/authz/authorize", memberToken, map[string]any{
		"tenant_id": tenantA.ID(), "resource": map[string]any{"type": resourceType, "id": "role-widget"}, "action": permissionKey,
	})
	if status != http.StatusOK || dataObject(t, payload)["allow"] != false || dataObject(t, payload)["reason"] != "no_matching_policy" {
		t.Fatalf("role binding removal should deny: status=%d payload=%v", status, payload)
	}
	status, payload = apiJSON(t, http.MethodDelete, rolesURL+"/"+customRoleID, tenantAdminAdminToken, nil)
	if status != http.StatusOK {
		t.Fatalf("delete custom role status = %d payload=%v", status, payload)
	}
	status, payload = apiJSON(t, http.MethodGet, server.URL+"/v1/admin/permissions?tenant_id="+url.QueryEscape(tenantA.ID()), tenantAdminAdminToken, nil)
	if status != http.StatusOK {
		t.Fatalf("tenant admin permission catalog status = %d payload=%v", status, payload)
	}
	if permissions, ok := payload["data"].([]any); !ok || len(permissions) == 0 {
		t.Fatalf("tenant admin permission catalog empty: %+v", payload)
	}
	status, _ = apiJSON(t, http.MethodGet, server.URL+"/v1/admin/permissions", tenantAdminAdminToken, nil)
	if status != http.StatusForbidden {
		t.Fatalf("tenant admin global permission catalog status = %d, want 403", status)
	}
	status, payload = apiJSON(t, http.MethodGet, server.URL+"/v1/admin/permissions", platformAdminAdminToken, nil)
	if status != http.StatusOK {
		t.Fatalf("platform permission catalog status = %d payload=%v", status, payload)
	}

	status, payload = apiJSON(t, http.MethodGet, server.URL+"/v1/authz/revision?tenant_id="+url.QueryEscape(tenantA.ID()), memberToken, nil)
	if status != http.StatusOK {
		t.Fatalf("revision status = %d payload=%v", status, payload)
	}
	revisionBefore := dataObject(t, payload)["policy_version"].(string)

	status, payload = apiJSON(t, http.MethodPost, server.URL+"/v1/grants", serviceAccessToken, map[string]any{
		"tenant_id": tenantA.ID(), "resource_type": resourceType, "resource_id": "widget-1",
		"subject_type": "user", "subject_id": member.ID(), "permission_key": permissionKey,
	})
	if status != http.StatusOK {
		t.Fatalf("create grant status = %d payload=%v", status, payload)
	}
	grant := dataObject(t, payload)
	grantID, _ := grant["id"].(string)
	if grantID == "" {
		t.Fatalf("grant id missing: %+v", grant)
	}
	status, payload = apiJSON(t, http.MethodGet, server.URL+"/v1/authz/revision?tenant_id="+url.QueryEscape(tenantA.ID()), memberToken, nil)
	if status != http.StatusOK {
		t.Fatalf("revision after grant status = %d", status)
	}
	revisionAfter := dataObject(t, payload)["policy_version"].(string)
	beforeNumber, _ := strconv.Atoi(revisionBefore)
	afterNumber, _ := strconv.Atoi(revisionAfter)
	if beforeNumber <= 1 {
		t.Fatalf("role/membership changes should advance revision, got %s", revisionBefore)
	}
	if afterNumber <= beforeNumber {
		t.Fatalf("revision did not increase: %s -> %s", revisionBefore, revisionAfter)
	}
	status, payload = apiJSON(t, http.MethodPost, server.URL+"/v1/authz/authorize", memberToken, map[string]any{
		"tenant_id": tenantA.ID(), "resource": map[string]any{"type": resourceType, "id": "widget-1"}, "action": permissionKey,
	})
	if status != http.StatusOK || dataObject(t, payload)["allow"] != true || dataObject(t, payload)["reason"] != "resource_grant" {
		t.Fatalf("ACL should allow member: status=%d payload=%v", status, payload)
	}
	status, payload = apiJSON(t, http.MethodGet, server.URL+"/v1/grants?tenant_id="+url.QueryEscape(tenantA.ID()), serviceAccessToken, nil)
	if status != http.StatusOK {
		t.Fatalf("list grants status = %d payload=%v", status, payload)
	}
	if grants, ok := payload["data"].([]any); !ok || len(grants) != 1 {
		t.Fatalf("unexpected grants list: %+v", payload)
	}
	status, payload = apiJSON(t, http.MethodPost, server.URL+"/v1/grants", serviceAccessToken, map[string]any{
		"tenant_id": tenantA.ID(), "resource_type": resourceType, "resource_id": "widget-1",
		"subject_type": "user", "subject_id": member.ID(), "permission_key": permissionKey,
	})
	if status != http.StatusConflict {
		t.Fatalf("duplicate grant status = %d payload=%v", status, payload)
	}
	status, _ = apiJSON(t, http.MethodPost, server.URL+"/v1/grants", memberToken, map[string]any{})
	if status != http.StatusForbidden {
		t.Fatalf("user token grants status = %d, want 403", status)
	}
	status, payload = apiJSON(t, http.MethodDelete, server.URL+"/v1/grants/"+grantID, serviceAccessToken, nil)
	if status != http.StatusOK {
		t.Fatalf("delete grant status = %d payload=%v", status, payload)
	}
	status, payload = apiJSON(t, http.MethodPost, server.URL+"/v1/authz/authorize", memberToken, map[string]any{
		"tenant_id": tenantA.ID(), "resource": map[string]any{"type": resourceType, "id": "widget-1"}, "action": permissionKey,
	})
	if status != http.StatusOK || dataObject(t, payload)["allow"] != false {
		t.Fatalf("ACL should be gone after delete: status=%d payload=%v", status, payload)
	}
	adminGrantsURL := server.URL + "/v1/admin/tenants/" + tenantA.ID() + "/grants"
	status, payload = apiJSON(t, http.MethodPost, adminGrantsURL, tenantAdminAdminToken, map[string]any{
		"resource_type": resourceType, "resource_id": "widget-2", "subject_type": "user",
		"subject_id": member.ID(), "permission_key": permissionKey,
	})
	if status != http.StatusOK {
		t.Fatalf("admin create grant status = %d payload=%v", status, payload)
	}
	adminGrant := dataObject(t, payload)
	adminGrantID, _ := adminGrant["id"].(string)
	if adminGrantID == "" || adminGrant["granted_by_user_id"] != tenantAdmin.ID() {
		t.Fatalf("unexpected admin grant: %+v", adminGrant)
	}
	status, payload = apiJSON(t, http.MethodGet, adminGrantsURL, tenantAdminAdminToken, nil)
	if status != http.StatusOK {
		t.Fatalf("admin list grants status = %d payload=%v", status, payload)
	}
	if grants, ok := payload["data"].([]any); !ok || len(grants) != 1 {
		t.Fatalf("unexpected admin grants list: %+v", payload)
	}
	status, _ = apiJSON(t, http.MethodPost, adminGrantsURL, memberAdminToken, map[string]any{
		"resource_type": resourceType, "resource_id": "widget-3", "subject_type": "user",
		"subject_id": member.ID(), "permission_key": permissionKey,
	})
	if status != http.StatusForbidden {
		t.Fatalf("non-admin create grant status = %d, want 403", status)
	}
	status, payload = apiJSON(t, http.MethodDelete, adminGrantsURL+"/"+adminGrantID, tenantAdminAdminToken, nil)
	if status != http.StatusOK {
		t.Fatalf("admin delete grant status = %d payload=%v", status, payload)
	}

	// Tenant isolation matrix: tenant A admin must not reach tenant B administration endpoints.
	tenantBBase := server.URL + "/v1/admin/tenants/" + tenantB.ID()
	for _, path := range []string{
		"/roles", "/role-bindings", "/grants", "/members", "/invitations",
	} {
		status, _ = apiJSON(t, http.MethodGet, tenantBBase+path, tenantAdminAdminToken, nil)
		if status != http.StatusForbidden {
			t.Fatalf("cross-tenant GET %s status = %d, want 403", path, status)
		}
	}
	status, _ = apiJSON(t, http.MethodPost, tenantBBase+"/grants", tenantAdminAdminToken, map[string]any{
		"resource_type": resourceType, "resource_id": "cross-tenant", "subject_type": "user",
		"subject_id": member.ID(), "permission_key": permissionKey,
	})
	if status != http.StatusForbidden {
		t.Fatalf("cross-tenant grant create status = %d, want 403", status)
	}
	status, _ = apiJSON(t, http.MethodPost, server.URL+"/v1/admin/platform-admins", tenantAdminAdminToken, map[string]any{
		"user_id": member.ID(),
	})
	if status != http.StatusForbidden {
		t.Fatalf("tenant admin grant platform admin status = %d, want 403", status)
	}

	// Concurrent admin grant creation must not lose policy revision increments.
	status, payload = apiJSON(t, http.MethodGet, server.URL+"/v1/authz/revision?tenant_id="+url.QueryEscape(tenantA.ID()), memberToken, nil)
	if status != http.StatusOK {
		t.Fatalf("concurrency revision before status = %d payload=%v", status, payload)
	}
	revisionBeforeText, _ := dataObject(t, payload)["policy_version"].(string)
	revisionBeforeNumber, err := strconv.Atoi(revisionBeforeText)
	if err != nil {
		t.Fatalf("parse revision before: %v", err)
	}
	const concurrentGrants = 8
	var wg sync.WaitGroup
	var failures []string
	var failureMu sync.Mutex
	for i := 0; i < concurrentGrants; i++ {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			body, err := json.Marshal(map[string]any{
				"resource_type": resourceType, "resource_id": fmt.Sprintf("concurrent-%d", index),
				"subject_type": "user", "subject_id": member.ID(), "permission_key": permissionKey,
			})
			if err != nil {
				failureMu.Lock()
				failures = append(failures, err.Error())
				failureMu.Unlock()
				return
			}
			request, err := http.NewRequest(http.MethodPost, adminGrantsURL, bytes.NewReader(body))
			if err != nil {
				failureMu.Lock()
				failures = append(failures, err.Error())
				failureMu.Unlock()
				return
			}
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Authorization", "Bearer "+tenantAdminAdminToken)
			response, err := http.DefaultClient.Do(request)
			if err != nil {
				failureMu.Lock()
				failures = append(failures, err.Error())
				failureMu.Unlock()
				return
			}
			defer response.Body.Close()
			if response.StatusCode != http.StatusOK {
				failureMu.Lock()
				failures = append(failures, fmt.Sprintf("status %d", response.StatusCode))
				failureMu.Unlock()
			}
		}(i)
	}
	wg.Wait()
	if len(failures) > 0 {
		t.Fatalf("concurrent grant failures: %v", failures)
	}
	status, payload = apiJSON(t, http.MethodGet, server.URL+"/v1/authz/revision?tenant_id="+url.QueryEscape(tenantA.ID()), memberToken, nil)
	if status != http.StatusOK {
		t.Fatalf("concurrency revision after status = %d payload=%v", status, payload)
	}
	revisionAfterText, _ := dataObject(t, payload)["policy_version"].(string)
	revisionAfterNumber, err := strconv.Atoi(revisionAfterText)
	if err != nil {
		t.Fatalf("parse revision after: %v", err)
	}
	if revisionAfterNumber != revisionBeforeNumber+concurrentGrants {
		t.Fatalf("concurrent grant revision = %d, want %d (before %d)",
			revisionAfterNumber, revisionBeforeNumber+concurrentGrants, revisionBeforeNumber)
	}
	status, payload = apiJSON(t, http.MethodGet, server.URL+"/v1/admin/audit-events?tenant_id="+url.QueryEscape(tenantA.ID())+"&action=grant.created&size=100", tenantAdminAdminToken, nil)
	if status != http.StatusOK {
		t.Fatalf("concurrent grant audit list status = %d payload=%v", status, payload)
	}
	if events, ok := payload["data"].([]any); !ok || len(events) < concurrentGrants {
		t.Fatalf("expected concurrent grant audit events: %+v", payload)
	}

	adminAppsURL := server.URL + "/v1/admin/applications"
	status, _ = apiJSON(t, http.MethodGet, adminAppsURL, tenantAdminAdminToken, nil)
	if status != http.StatusForbidden {
		t.Fatalf("tenant admin application admin status = %d, want 403", status)
	}
	status, payload = apiJSON(t, http.MethodPost, adminAppsURL, platformAdminAdminToken, map[string]any{
		"name": "Admin Created", "slug": "admin-app-" + suffix, "client_type": "confidential",
		"token_endpoint_auth_method": "client_secret_post",
		"allowed_grant_types":        []string{"client_credentials"},
		"allowed_scopes":             []string{"iam.runtime"},
	})
	if status != http.StatusOK {
		t.Fatalf("admin create application status = %d payload=%v", status, payload)
	}
	created := dataObject(t, payload)
	createdApp, ok := created["application"].(map[string]any)
	if !ok {
		t.Fatalf("created application missing: %+v", created)
	}
	createdAppID, _ := createdApp["app_id"].(string)
	createdAppSlug, _ := createdApp["slug"].(string)
	createdAppSecret, _ := created["app_secret"].(string)
	if createdAppID == "" || createdAppSlug == "" || createdAppSecret == "" {
		t.Fatalf("created application credentials missing: %+v", created)
	}
	createdPolicy, ok := createdApp["claim_policy"].(map[string]any)
	if !ok {
		t.Fatalf("created application missing default claim policy: %+v", createdApp)
	}
	if _, ok := createdPolicy["userinfo"]; !ok {
		t.Fatalf("default claim policy missing userinfo claims: %+v", createdPolicy)
	}
	adminAppToken, err := app.OAuthSvc.Token(ctx, oauthservice.TokenInput{
		GrantType: "client_credentials", ClientID: createdAppID, ClientSecret: createdAppSecret,
		ClientAuthMethod: "client_secret_post", Scope: "iam.runtime",
	})
	if err != nil {
		t.Fatalf("issue admin-created app token: %v", err)
	}
	if _, err := app.OAuthSvc.VerifyAccessToken(ctx, adminAppToken.AccessToken); err != nil {
		t.Fatalf("verify admin-created app token: %v", err)
	}
	status, payload = apiJSON(t, http.MethodPatch, adminAppsURL+"/"+createdAppID, platformAdminAdminToken, map[string]any{
		"name":         "Admin Created Updated",
		"claim_policy": map[string]any{"id_token": []string{}, "userinfo": []string{"name"}},
	})
	updatedApp := dataObject(t, payload)
	updatedPolicy, ok := updatedApp["claim_policy"].(map[string]any)
	if status != http.StatusOK || updatedApp["name"] != "Admin Created Updated" || !ok {
		t.Fatalf("admin patch application status = %d payload=%v", status, payload)
	}
	if idTokenClaims, ok := updatedPolicy["id_token"].([]any); !ok || len(idTokenClaims) != 0 {
		t.Fatalf("patched application claim policy = %+v, want empty id_token claims", updatedPolicy)
	}
	status, payload = apiJSON(t, http.MethodPost, adminAppsURL+"/"+createdAppID+"/disable", platformAdminAdminToken, nil)
	if status != http.StatusOK || dataObject(t, payload)["status"] != "disabled" {
		t.Fatalf("admin disable application status = %d payload=%v", status, payload)
	}
	if _, err := app.OAuthSvc.VerifyAccessToken(ctx, adminAppToken.AccessToken); err == nil {
		t.Fatal("disabled application access token should be invalid")
	}
	status, payload = apiJSON(t, http.MethodPost, adminAppsURL+"/"+createdAppID+"/enable", platformAdminAdminToken, nil)
	if status != http.StatusOK || dataObject(t, payload)["status"] != "active" {
		t.Fatalf("admin enable application status = %d payload=%v", status, payload)
	}
	if _, err := app.OAuthSvc.VerifyAccessToken(ctx, adminAppToken.AccessToken); err != nil {
		t.Fatalf("re-enabled application access token should verify: %v", err)
	}

	secretsURL := adminAppsURL + "/" + createdAppID + "/secrets"
	status, payload = apiJSON(t, http.MethodGet, secretsURL, platformAdminAdminToken, nil)
	if status != http.StatusOK {
		t.Fatalf("admin list secrets status = %d payload=%v", status, payload)
	}
	initialSecrets, ok := payload["data"].([]any)
	if !ok || len(initialSecrets) != 1 {
		t.Fatalf("unexpected initial secrets: %+v", payload)
	}
	initialSecretID, _ := initialSecrets[0].(map[string]any)["id"].(string)
	status, payload = apiJSON(t, http.MethodPost, secretsURL, platformAdminAdminToken, nil)
	if status != http.StatusOK {
		t.Fatalf("admin create secret status = %d payload=%v", status, payload)
	}
	newSecretData := dataObject(t, payload)
	newSecretMetadata, _ := newSecretData["secret"].(map[string]any)
	newSecretID, _ := newSecretMetadata["id"].(string)
	newRawSecret, _ := newSecretData["app_secret"].(string)
	if newSecretID == "" || newRawSecret == "" {
		t.Fatalf("created secret missing: %+v", newSecretData)
	}
	if _, err := app.Apps.AuthenticateClient(ctx, createdAppID, newRawSecret, "client_secret_post"); err != nil {
		t.Fatalf("new secret should authenticate: %v", err)
	}
	status, payload = apiJSON(t, http.MethodPost, secretsURL+"/"+initialSecretID+"/retire", platformAdminAdminToken, nil)
	if status != http.StatusOK {
		t.Fatalf("retire secret status = %d payload=%v", status, payload)
	}
	if _, err := app.Apps.AuthenticateClient(ctx, createdAppID, createdAppSecret, "client_secret_post"); err == nil {
		t.Fatal("retired secret should not authenticate")
	}
	status, payload = apiJSON(t, http.MethodPost, secretsURL+"/"+newSecretID+"/revoke", platformAdminAdminToken, nil)
	if status != http.StatusOK {
		t.Fatalf("revoke secret status = %d payload=%v", status, payload)
	}
	if _, err := app.Apps.AuthenticateClient(ctx, createdAppID, newRawSecret, "client_secret_post"); err == nil {
		t.Fatal("revoked secret should not authenticate")
	}
	status, payload = apiJSON(t, http.MethodPost, adminAppsURL+"/"+createdAppID+"/resource-types", platformAdminAdminToken, map[string]any{
		"key": "widget", "description": "Widgets",
	})
	if status != http.StatusOK {
		t.Fatalf("admin register resource type status = %d payload=%v", status, payload)
	}
	status, payload = apiJSON(t, http.MethodGet, adminAppsURL+"/"+createdAppID+"/resource-types", platformAdminAdminToken, nil)
	if status != http.StatusOK {
		t.Fatalf("admin list resource types status = %d payload=%v", status, payload)
	}
	if items, ok := payload["data"].([]any); !ok || len(items) != 1 {
		t.Fatalf("admin resource types list unexpected: %+v", payload)
	}
	status, payload = apiJSON(t, http.MethodPost, adminAppsURL+"/"+createdAppID+"/permissions", platformAdminAdminToken, map[string]any{
		"permission_key": createdAppSlug + ".widget.read",
		"resource_type":  createdAppSlug + ".widget",
		"action":         "read",
	})
	if status != http.StatusOK {
		t.Fatalf("admin register permission status = %d payload=%v", status, payload)
	}

	status, payload = apiJSON(t, http.MethodPost, server.URL+"/v1/application-requests", memberToken, map[string]any{
		"name": "User Requested", "slug": "user-request-" + suffix,
		"redirect_uris":       []string{"https://requested.example.com/callback"},
		"allowed_grant_types": []string{"authorization_code", "refresh_token"},
		"allowed_scopes":      []string{"openid", "profile"},
	})
	if status != http.StatusOK {
		t.Fatalf("user application request status = %d payload=%v", status, payload)
	}
	userRequest := dataObject(t, payload)
	userRequestID, _ := userRequest["id"].(string)
	if userRequestID == "" || userRequest["status"] != "pending_review" {
		t.Fatalf("unexpected user application request: %+v", userRequest)
	}
	status, payload = apiJSON(t, http.MethodPost, server.URL+"/v1/admin/application-requests/"+userRequestID+"/approve", platformAdminAdminToken, nil)
	if status != http.StatusOK {
		t.Fatalf("approve application request status = %d payload=%v", status, payload)
	}
	approval := dataObject(t, payload)
	approvedRequestApp, _ := approval["application"].(map[string]any)
	if approvedRequestApp["slug"] != "user-request-"+suffix || approval["app_secret"] == nil {
		t.Fatalf("unexpected application approval: %+v", approval)
	}
	status, payload = apiJSON(t, http.MethodPost, server.URL+"/v1/application-requests", memberToken, map[string]any{
		"name": "Rejected Request", "slug": "rejected-request-" + suffix,
		"redirect_uris":       []string{"https://rejected.example.com/callback"},
		"allowed_grant_types": []string{"authorization_code"},
		"allowed_scopes":      []string{"openid"},
	})
	if status != http.StatusOK {
		t.Fatalf("second user application request status = %d payload=%v", status, payload)
	}
	rejectedRequestID, _ := dataObject(t, payload)["id"].(string)
	status, payload = apiJSON(t, http.MethodPost, server.URL+"/v1/admin/application-requests/"+rejectedRequestID+"/reject", platformAdminAdminToken, map[string]any{
		"reason": "not eligible",
	})
	if status != http.StatusOK || dataObject(t, payload)["status"] != "rejected" {
		t.Fatalf("reject application request status = %d payload=%v", status, payload)
	}
	status, payload = apiJSON(t, http.MethodGet, server.URL+"/v1/admin/application-requests?status=rejected", platformAdminAdminToken, nil)
	if status != http.StatusOK {
		t.Fatalf("list application requests status = %d payload=%v", status, payload)
	}

	status, payload = apiJSON(t, http.MethodGet, server.URL+"/v1/admin/audit-events?tenant_id="+url.QueryEscape(tenantA.ID())+"&size=100", tenantAdminAdminToken, nil)
	if status != http.StatusOK {
		t.Fatalf("tenant admin audit list status = %d payload=%v", status, payload)
	}
	if events, ok := payload["data"].([]any); !ok || len(events) == 0 {
		t.Fatalf("expected tenant audit events: %+v", payload)
	}
	status, payload = apiJSON(t, http.MethodGet, server.URL+"/v1/admin/audit-events?tenant_id="+url.QueryEscape(tenantA.ID())+"&action=authz.authorize&size=100", tenantAdminAdminToken, nil)
	if status != http.StatusOK {
		t.Fatalf("authorize audit list status = %d payload=%v", status, payload)
	}
	if events, ok := payload["data"].([]any); !ok || len(events) == 0 {
		t.Fatalf("expected authorize decision audit events: %+v", payload)
	}
	status, _ = apiJSON(t, http.MethodGet, server.URL+"/v1/admin/audit-events?tenant_id="+url.QueryEscape(tenantA.ID()), memberAdminToken, nil)
	if status != http.StatusForbidden {
		t.Fatalf("non-admin audit list status = %d, want 403", status)
	}
	status, _ = apiJSON(t, http.MethodGet, server.URL+"/v1/admin/audit-events", tenantAdminAdminToken, nil)
	if status != http.StatusForbidden {
		t.Fatalf("tenant admin global audit list status = %d, want 403", status)
	}
	status, payload = apiJSON(t, http.MethodGet, server.URL+"/v1/admin/audit-events?action=platform_admin.granted&size=100", platformAdminAdminToken, nil)
	if status != http.StatusOK {
		t.Fatalf("platform admin audit list status = %d payload=%v", status, payload)
	}

	platformAdminsURL := server.URL + "/v1/admin/platform-admins"
	status, payload = apiJSON(t, http.MethodGet, platformAdminsURL, platformAdminAdminToken, nil)
	if status != http.StatusOK {
		t.Fatalf("platform admin list status = %d payload=%v", status, payload)
	}
	platformAdmins, ok := payload["data"].([]any)
	if !ok || len(platformAdmins) == 0 {
		t.Fatalf("platform admin list empty: %+v", payload)
	}
	status, _ = apiJSON(t, http.MethodGet, platformAdminsURL, tenantAdminAdminToken, nil)
	if status != http.StatusForbidden {
		t.Fatalf("tenant admin platform admin list status = %d, want 403", status)
	}
	status, payload = apiJSON(t, http.MethodPost, platformAdminsURL, platformAdminAdminToken, map[string]any{"user_id": member.ID()})
	if status != http.StatusOK || dataObject(t, payload)["user_id"] != member.ID() {
		t.Fatalf("grant platform admin status = %d payload=%v", status, payload)
	}
	status, payload = apiJSON(t, http.MethodGet, server.URL+"/v1/admin/me", memberAdminToken, nil)
	if status != http.StatusOK || dataObject(t, payload)["platform_admin"] != true {
		t.Fatalf("new platform admin me status = %d payload=%v", status, payload)
	}
	status, payload = apiJSON(t, http.MethodDelete, platformAdminsURL+"/"+member.ID(), platformAdminAdminToken, nil)
	if status != http.StatusOK {
		t.Fatalf("revoke platform admin status = %d payload=%v", status, payload)
	}
	status, _ = apiJSON(t, http.MethodGet, server.URL+"/v1/admin/me", memberAdminToken, nil)
	if status != http.StatusForbidden {
		t.Fatalf("revoked platform admin me status = %d, want 403", status)
	}

	// Registered users: tenant admins can review their own tenant's requests and assign roles.
	registrationEmail := "approve-" + suffix + "@example.com"
	var registrationID string
	if err := app.DB.QueryRow(ctx, `INSERT INTO user_registration_requests
		(id, email, display_name, requested_tenant_id, status, email_verified_at, created_at, updated_at)
		VALUES (gen_random_uuid(), $1, 'Approve Me', $2::uuid, 'pending_review', now(), now(), now())
		RETURNING id::text`, registrationEmail, tenantA.ID()).Scan(&registrationID); err != nil {
		t.Fatalf("insert registration request: %v", err)
	}
	status, payload = apiJSON(t, http.MethodGet, server.URL+"/v1/admin/registration-requests?tenant_id="+url.QueryEscape(tenantA.ID())+"&status=pending_review", tenantAdminAdminToken, nil)
	if status != http.StatusOK {
		t.Fatalf("registration list status = %d payload=%v", status, payload)
	}
	var tenantAdminRoleID string
	if err := app.DB.QueryRow(ctx, `SELECT id::text FROM roles WHERE tenant_id = $1::uuid AND code = 'tenant_admin'`, tenantA.ID()).Scan(&tenantAdminRoleID); err != nil {
		t.Fatalf("load tenant_admin role: %v", err)
	}
	status, payload = apiJSON(t, http.MethodPost, server.URL+"/v1/admin/registration-requests/"+registrationID+"/approve", tenantAdminAdminToken, map[string]any{
		"role_ids": []string{tenantAdminRoleID},
	})
	if status != http.StatusOK {
		t.Fatalf("approve registration status = %d payload=%v", status, payload)
	}
	approvedRegistration := dataObject(t, payload)
	approvedUserID, _ := approvedRegistration["created_user_id"].(string)
	if approvedRegistration["status"] != "approved_pending_activation" || approvedUserID == "" {
		t.Fatalf("unexpected approved registration: %+v", approvedRegistration)
	}
	var bindingCount int
	if err := app.DB.QueryRow(ctx, `SELECT COUNT(*) FROM role_bindings
		WHERE tenant_id = $1::uuid AND subject_type = 'user' AND subject_id = $2::uuid AND role_id = $3::uuid`,
		tenantA.ID(), approvedUserID, tenantAdminRoleID).Scan(&bindingCount); err != nil || bindingCount != 1 {
		t.Fatalf("registration role binding count = %d err=%v", bindingCount, err)
	}
	var membershipCount int
	if err := app.DB.QueryRow(ctx, `SELECT COUNT(*) FROM memberships
		WHERE tenant_id = $1::uuid AND user_id = $2::uuid`, tenantA.ID(), approvedUserID).Scan(&membershipCount); err != nil || membershipCount != 1 {
		t.Fatalf("registration membership count = %d err=%v", membershipCount, err)
	}

	// Cross-tenant review is rejected.
	var foreignRegistrationID string
	if err := app.DB.QueryRow(ctx, `INSERT INTO user_registration_requests
		(id, email, display_name, requested_tenant_id, status, email_verified_at, created_at, updated_at)
		VALUES (gen_random_uuid(), $1, 'Foreign Request', $2::uuid, 'pending_review', now(), now(), now())
		RETURNING id::text`, "foreign-"+suffix+"@example.com", tenantB.ID()).Scan(&foreignRegistrationID); err != nil {
		t.Fatalf("insert foreign registration: %v", err)
	}
	status, _ = apiJSON(t, http.MethodGet, server.URL+"/v1/admin/registration-requests/"+foreignRegistrationID, tenantAdminAdminToken, nil)
	if status != http.StatusForbidden {
		t.Fatalf("cross-tenant registration detail status = %d, want 403", status)
	}
	status, _ = apiJSON(t, http.MethodGet, server.URL+"/v1/admin/registration-requests?tenant_id="+url.QueryEscape(tenantB.ID()), tenantAdminAdminToken, nil)
	if status != http.StatusForbidden {
		t.Fatalf("cross-tenant registration list status = %d, want 403", status)
	}

	// Reject flow returns the updated request.
	var rejectRegistrationID string
	if err := app.DB.QueryRow(ctx, `INSERT INTO user_registration_requests
		(id, email, display_name, requested_tenant_id, status, email_verified_at, created_at, updated_at)
		VALUES (gen_random_uuid(), $1, 'Reject Me', $2::uuid, 'pending_review', now(), now(), now())
		RETURNING id::text`, "reject-"+suffix+"@example.com", tenantA.ID()).Scan(&rejectRegistrationID); err != nil {
		t.Fatalf("insert rejected registration: %v", err)
	}
	status, payload = apiJSON(t, http.MethodPost, server.URL+"/v1/admin/registration-requests/"+rejectRegistrationID+"/reject", tenantAdminAdminToken, map[string]any{"reason": "not eligible"})
	if status != http.StatusOK || dataObject(t, payload)["status"] != "rejected" {
		t.Fatalf("reject registration status = %d payload=%v", status, payload)
	}

	// User administration.
	usersURL := server.URL + "/v1/admin/users"
	status, payload = apiJSON(t, http.MethodGet, usersURL+"?query="+url.QueryEscape(member.Email()), platformAdminAdminToken, nil)
	if status != http.StatusOK {
		t.Fatalf("user list status = %d payload=%v", status, payload)
	}
	if items, ok := payload["data"].([]any); !ok || len(items) == 0 {
		t.Fatalf("user list empty: %+v", payload)
	}
	status, _ = apiJSON(t, http.MethodGet, usersURL, tenantAdminAdminToken, nil)
	if status != http.StatusForbidden {
		t.Fatalf("tenant admin user list status = %d, want 403", status)
	}
	status, payload = apiJSON(t, http.MethodGet, usersURL+"/"+member.ID(), platformAdminAdminToken, nil)
	if status != http.StatusOK || dataObject(t, payload)["email"] != member.Email() {
		t.Fatalf("user detail status = %d payload=%v", status, payload)
	}
	status, payload = apiJSON(t, http.MethodPatch, usersURL+"/"+member.ID(), platformAdminAdminToken, map[string]any{
		"display_name": "Member Updated", "locale": "en-US", "timezone": "UTC",
		"profile_claims": map[string]any{"given_name": "Member", "preferred_username": "member-" + suffix},
	})
	updatedMember := dataObject(t, payload)
	updatedProfile, ok := updatedMember["profile_claims"].(map[string]any)
	if status != http.StatusOK || updatedMember["display_name"] != "Member Updated" || updatedMember["locale"] != "en-US" || !ok || updatedProfile["given_name"] != "Member" {
		t.Fatalf("update user profile status = %d payload=%v", status, payload)
	}
	status, _ = apiJSON(t, http.MethodPatch, usersURL+"/"+member.ID(), platformAdminAdminToken, map[string]any{
		"profile_claims": map[string]any{"roles": []string{"admin"}},
	})
	if status != http.StatusBadRequest {
		t.Fatalf("unsupported profile claim status = %d, want 400", status)
	}
	status, payload = apiJSON(t, http.MethodPost, usersURL+"/"+member.ID()+"/disable", platformAdminAdminToken, nil)
	if status != http.StatusOK || dataObject(t, payload)["status"] != "disabled" {
		t.Fatalf("disable user status = %d payload=%v", status, payload)
	}
	if _, err := app.OAuthSvc.VerifyAccessToken(ctx, memberToken); err == nil {
		t.Fatal("disabled user's access token should be invalid")
	}
	status, payload = apiJSON(t, http.MethodPost, usersURL+"/"+member.ID()+"/enable", platformAdminAdminToken, nil)
	if status != http.StatusOK || dataObject(t, payload)["status"] != "active" {
		t.Fatalf("enable user status = %d payload=%v", status, payload)
	}
	if _, err := app.OAuthSvc.VerifyAccessToken(ctx, memberToken); err != nil {
		t.Fatalf("re-enabled user's access token should verify: %v", err)
	}
	throwaway, err := app.Auth.BootstrapActiveUser(ctx, "throwaway-"+suffix+"@example.com", "Throwaway", "Password123!")
	if err != nil {
		t.Fatalf("create throwaway user: %v", err)
	}
	status, payload = apiJSON(t, http.MethodPost, usersURL+"/"+throwaway.ID()+"/disable", platformAdminAdminToken, nil)
	if status != http.StatusOK || dataObject(t, payload)["status"] != "disabled" {
		t.Fatalf("disable throwaway user status = %d payload=%v", status, payload)
	}
	status, payload = apiJSON(t, http.MethodPost, usersURL+"/"+throwaway.ID()+"/enable", platformAdminAdminToken, nil)
	if status != http.StatusOK || dataObject(t, payload)["status"] != "active" {
		t.Fatalf("enable throwaway user status = %d payload=%v", status, payload)
	}
	status, payload = apiJSON(t, http.MethodPost, usersURL+"/"+throwaway.ID()+"/delete", platformAdminAdminToken, nil)
	if status != http.StatusOK || dataObject(t, payload)["status"] != "pending_deletion" {
		t.Fatalf("delete user status = %d payload=%v", status, payload)
	}
	userEventRows, err := app.DB.Query(ctx, `SELECT event_type FROM outbox_events
		WHERE aggregate_type = 'user' AND aggregate_id = $1`, throwaway.ID())
	if err != nil {
		t.Fatalf("query user outbox events: %v", err)
	}
	userEventTypes := map[string]bool{}
	for userEventRows.Next() {
		var eventType string
		if err := userEventRows.Scan(&eventType); err != nil {
			userEventRows.Close()
			t.Fatalf("scan user outbox event: %v", err)
		}
		userEventTypes[eventType] = true
	}
	if err := userEventRows.Err(); err != nil {
		userEventRows.Close()
		t.Fatalf("iterate user outbox events: %v", err)
	}
	userEventRows.Close()
	for _, eventType := range []string{"user.created", "user.disabled", "user.enabled", "user.deletion_requested"} {
		if !userEventTypes[eventType] {
			t.Fatalf("missing user outbox event %s, got %+v", eventType, userEventTypes)
		}
	}

	// Tenant administration.
	tenantsURL := server.URL + "/v1/admin/tenants"
	status, payload = apiJSON(t, http.MethodPost, tenantsURL, platformAdminAdminToken, map[string]any{
		"name": "Reserved Tenant", "slug": "admin",
	})
	if status != http.StatusBadRequest {
		t.Fatalf("reserved tenant slug status = %d payload=%v, want 400", status, payload)
	}
	status, payload = apiJSON(t, http.MethodGet, tenantsURL, platformAdminAdminToken, nil)
	if status != http.StatusOK {
		t.Fatalf("tenant list status = %d payload=%v", status, payload)
	}
	status, _ = apiJSON(t, http.MethodGet, tenantsURL, tenantAdminAdminToken, nil)
	if status != http.StatusForbidden {
		t.Fatalf("tenant admin tenant list status = %d, want 403", status)
	}
	status, payload = apiJSON(t, http.MethodPost, tenantsURL, platformAdminAdminToken, map[string]any{
		"name": "Settings Tenant", "slug": "settings-rejected-" + suffix, "settings": map[string]any{"region": "test"},
	})
	if status != http.StatusBadRequest {
		t.Fatalf("tenant settings status = %d payload=%v, want 400", status, payload)
	}
	status, payload = apiJSON(t, http.MethodPost, tenantsURL, platformAdminAdminToken, map[string]any{
		"name": "Runtime C", "slug": "runtime-c-" + suffix,
	})
	if status != http.StatusOK {
		t.Fatalf("create tenant status = %d payload=%v", status, payload)
	}
	tenantC := dataObject(t, payload)
	if _, hasSettings := tenantC["settings"]; hasSettings {
		t.Fatalf("tenant response must not expose settings: %+v", tenantC)
	}
	tenantCID, _ := tenantC["id"].(string)
	if tenantCID == "" || tenantC["status"] != "active" {
		t.Fatalf("unexpected created tenant: %+v", tenantC)
	}
	status, payload = apiJSON(t, http.MethodGet, tenantsURL+"/"+tenantA.ID(), tenantAdminAdminToken, nil)
	if status != http.StatusOK || dataObject(t, payload)["id"] != tenantA.ID() {
		t.Fatalf("tenant detail status = %d payload=%v", status, payload)
	}
	status, _ = apiJSON(t, http.MethodGet, tenantsURL+"/"+tenantCID, tenantAdminAdminToken, nil)
	if status != http.StatusForbidden {
		t.Fatalf("cross-tenant detail status = %d, want 403", status)
	}
	status, payload = apiJSON(t, http.MethodPatch, tenantsURL+"/"+tenantCID, platformAdminAdminToken, map[string]any{
		"name": "Runtime C Updated", "status": "disabled",
	})
	if status != http.StatusOK || dataObject(t, payload)["status"] != "disabled" {
		t.Fatalf("patch tenant status = %d payload=%v", status, payload)
	}
	status, payload = apiJSON(t, http.MethodPatch, tenantsURL+"/"+tenantCID, platformAdminAdminToken, map[string]any{"status": "active"})
	if status != http.StatusOK || dataObject(t, payload)["status"] != "active" {
		t.Fatalf("re-enable tenant status = %d payload=%v", status, payload)
	}

	// Members: add, list, update roles/status, remove.
	memberCandidate, err := app.Auth.BootstrapActiveUser(ctx, "member-candidate-"+suffix+"@example.com", "Member Candidate", "Password123!")
	if err != nil {
		t.Fatalf("create member candidate: %v", err)
	}
	var tenantBRoleID, tenantBMemberRoleID string
	if err := app.DB.QueryRow(ctx, `SELECT id::text FROM roles WHERE tenant_id = $1::uuid AND code = 'tenant_admin'`, tenantB.ID()).Scan(&tenantBRoleID); err != nil {
		t.Fatalf("load tenantB tenant_admin role: %v", err)
	}
	if err := app.DB.QueryRow(ctx, `SELECT id::text FROM roles WHERE tenant_id = $1::uuid AND code = 'member'`, tenantB.ID()).Scan(&tenantBMemberRoleID); err != nil {
		t.Fatalf("load tenantB member role: %v", err)
	}
	membersURL := tenantsURL + "/" + tenantB.ID() + "/members"
	status, payload = apiJSON(t, http.MethodPost, membersURL, platformAdminAdminToken, map[string]any{
		"user_id": memberCandidate.ID(), "role_ids": []string{tenantBRoleID},
	})
	if status != http.StatusOK {
		t.Fatalf("add member status = %d payload=%v", status, payload)
	}
	if dataObject(t, payload)["user_id"] != memberCandidate.ID() {
		t.Fatalf("unexpected added member: %+v", payload)
	}
	status, payload = apiJSON(t, http.MethodGet, membersURL+"?size=100", platformAdminAdminToken, nil)
	if status != http.StatusOK {
		t.Fatalf("member list status = %d payload=%v", status, payload)
	}
	if items, ok := payload["data"].([]any); !ok || len(items) == 0 {
		t.Fatalf("member list empty: %+v", payload)
	}
	status, payload = apiJSON(t, http.MethodPatch, membersURL+"/"+memberCandidate.ID(), platformAdminAdminToken, map[string]any{
		"status": "disabled", "role_ids": []string{tenantBMemberRoleID},
	})
	if status != http.StatusOK || dataObject(t, payload)["status"] != "disabled" {
		t.Fatalf("update member status = %d payload=%v", status, payload)
	}
	var tenantAdminBindings, memberBindings int
	if err := app.DB.QueryRow(ctx, `SELECT COUNT(*) FROM role_bindings WHERE tenant_id = $1::uuid AND subject_id = $2::uuid AND role_id = $3::uuid`,
		tenantB.ID(), memberCandidate.ID(), tenantBRoleID).Scan(&tenantAdminBindings); err != nil {
		t.Fatalf("count old bindings: %v", err)
	}
	if err := app.DB.QueryRow(ctx, `SELECT COUNT(*) FROM role_bindings WHERE tenant_id = $1::uuid AND subject_id = $2::uuid AND role_id = $3::uuid`,
		tenantB.ID(), memberCandidate.ID(), tenantBMemberRoleID).Scan(&memberBindings); err != nil {
		t.Fatalf("count member bindings: %v", err)
	}
	if tenantAdminBindings != 0 || memberBindings != 1 {
		t.Fatalf("role replacement mismatch: old=%d member=%d", tenantAdminBindings, memberBindings)
	}
	status, payload = apiJSON(t, http.MethodPatch, membersURL+"/"+memberCandidate.ID(), platformAdminAdminToken, map[string]any{"status": "active"})
	if status != http.StatusOK || dataObject(t, payload)["status"] != "active" {
		t.Fatalf("re-enable member status = %d payload=%v", status, payload)
	}
	status, payload = apiJSON(t, http.MethodDelete, membersURL+"/"+memberCandidate.ID(), platformAdminAdminToken, nil)
	if status != http.StatusOK {
		t.Fatalf("remove member status = %d payload=%v", status, payload)
	}
	var remainingBindings int
	if err := app.DB.QueryRow(ctx, `SELECT COUNT(*) FROM role_bindings WHERE tenant_id = $1::uuid AND subject_id = $2::uuid`,
		tenantB.ID(), memberCandidate.ID()).Scan(&remainingBindings); err != nil || remainingBindings != 0 {
		t.Fatalf("remaining member bindings = %d err=%v", remainingBindings, err)
	}

	// Invitation list/create/revoke.
	var tenantAMemberRoleID string
	if err := app.DB.QueryRow(ctx, `SELECT id::text FROM roles WHERE tenant_id = $1::uuid AND code = 'member'`, tenantA.ID()).Scan(&tenantAMemberRoleID); err != nil {
		t.Fatalf("load tenantA member role: %v", err)
	}
	invitationsURL := tenantsURL + "/" + tenantA.ID() + "/invitations"
	inviteEmail := "invite-" + suffix + "@example.com"
	status, payload = apiJSON(t, http.MethodPost, invitationsURL, tenantAdminAdminToken, map[string]any{
		"email": inviteEmail, "role_ids": []string{tenantAMemberRoleID}, "expires_in": 3600,
	})
	if status != http.StatusOK {
		t.Fatalf("create invitation status = %d payload=%v", status, payload)
	}
	invitationCreate := dataObject(t, payload)
	invitationID, _ := invitationCreate["invitation_id"].(string)
	if invitationID == "" {
		t.Fatalf("invitation id missing: %+v", invitationCreate)
	}
	if _, leaked := payload["invitation_url"]; leaked {
		t.Fatalf("invitation response leaked invitation url")
	}
	status, payload = apiJSON(t, http.MethodGet, invitationsURL+"?status=pending&size=100", tenantAdminAdminToken, nil)
	if status != http.StatusOK {
		t.Fatalf("invitation list status = %d payload=%v", status, payload)
	}
	status, payload = apiJSON(t, http.MethodPost, invitationsURL+"/"+invitationID+"/revoke", tenantAdminAdminToken, nil)
	if status != http.StatusOK {
		t.Fatalf("revoke invitation status = %d payload=%v", status, payload)
	}
	status, payload = apiJSON(t, http.MethodGet, invitationsURL+"?status=revoked&size=100", tenantAdminAdminToken, nil)
	if status != http.StatusOK {
		t.Fatalf("revoked invitation list status = %d payload=%v", status, payload)
	}

	// Application events are projected into the history read model and exposed by the admin API.
	historyProjector := &applicationprojection.HistoryProjector{History: applicationinfra.NewEventHistoryStore(app.DB)}
	var applicationEvent auditdomain.OutboxEvent
	var applicationPayload []byte
	if err := app.DB.QueryRow(ctx, `SELECT id::text, event_type, aggregate_type, aggregate_id, payload, available_at, attempts
		FROM outbox_events WHERE aggregate_id = $1 AND event_type = 'application.created'
		ORDER BY created_at LIMIT 1`, serviceApp.AppID()).Scan(
		&applicationEvent.ID, &applicationEvent.EventType, &applicationEvent.AggregateType,
		&applicationEvent.AggregateID, &applicationPayload, &applicationEvent.AvailableAt, &applicationEvent.Attempts,
	); err != nil {
		t.Fatalf("find application outbox event: %v", err)
	}
	applicationEvent.Payload = json.RawMessage(applicationPayload)
	if err := historyProjector.Handle(ctx, applicationEvent); err != nil {
		t.Fatalf("project application event: %v", err)
	}
	if err := historyProjector.Handle(ctx, applicationEvent); err != nil {
		t.Fatalf("project duplicate application event: %v", err)
	}
	status, payload = apiJSON(t, http.MethodGet, server.URL+"/v1/admin/applications/"+serviceApp.AppID()+"/events", platformAdminAdminToken, nil)
	if status != http.StatusOK {
		t.Fatalf("application events status = %d payload=%v", status, payload)
	}
	if events, ok := payload["data"].([]any); !ok || len(events) != 1 {
		t.Fatalf("application events payload = %+v", payload)
	}
	status, payload = apiJSON(t, http.MethodGet, server.URL+"/v1/admin/applications/"+serviceApp.AppID()+"/events?event_type=application.updated", platformAdminAdminToken, nil)
	if status != http.StatusOK {
		t.Fatalf("filtered application events status = %d payload=%v", status, payload)
	}
	if events, ok := payload["data"].([]any); !ok || len(events) != 0 {
		t.Fatalf("filtered application events payload = %+v", payload)
	}
	var requestEvent auditdomain.OutboxEvent
	var requestPayload []byte
	if err := app.DB.QueryRow(ctx, `SELECT id::text, event_type, aggregate_type, aggregate_id, payload, available_at, attempts
		FROM outbox_events WHERE aggregate_id = $1 AND event_type = 'application_request.approved'
		ORDER BY created_at LIMIT 1`, userRequestID).Scan(
		&requestEvent.ID, &requestEvent.EventType, &requestEvent.AggregateType,
		&requestEvent.AggregateID, &requestPayload, &requestEvent.AvailableAt, &requestEvent.Attempts,
	); err != nil {
		t.Fatalf("find application request outbox event: %v", err)
	}
	requestEvent.Payload = json.RawMessage(requestPayload)
	if err := historyProjector.Handle(ctx, requestEvent); err != nil {
		t.Fatalf("project application request event: %v", err)
	}
	status, payload = apiJSON(t, http.MethodGet, server.URL+"/v1/admin/application-requests/"+userRequestID+"/events", platformAdminAdminToken, nil)
	if status != http.StatusOK {
		t.Fatalf("application request events status = %d payload=%v", status, payload)
	}
	if events, ok := payload["data"].([]any); !ok || len(events) == 0 {
		t.Fatalf("application request events payload = %+v", payload)
	}
	var userHistoryEvent auditdomain.OutboxEvent
	var userHistoryPayload []byte
	if err := app.DB.QueryRow(ctx, `SELECT id::text, event_type, aggregate_type, aggregate_id, payload, available_at, attempts
		FROM outbox_events WHERE aggregate_id = $1 AND event_type = 'user.created'
		ORDER BY created_at LIMIT 1`, throwaway.ID()).Scan(
		&userHistoryEvent.ID, &userHistoryEvent.EventType, &userHistoryEvent.AggregateType,
		&userHistoryEvent.AggregateID, &userHistoryPayload, &userHistoryEvent.AvailableAt, &userHistoryEvent.Attempts,
	); err != nil {
		t.Fatalf("find user outbox event: %v", err)
	}
	userHistoryEvent.Payload = json.RawMessage(userHistoryPayload)
	if err := historyProjector.Handle(ctx, userHistoryEvent); err != nil {
		t.Fatalf("project user event: %v", err)
	}
	status, payload = apiJSON(t, http.MethodGet, server.URL+"/v1/admin/domain-events?aggregate_type=user&aggregate_id="+throwaway.ID(), platformAdminAdminToken, nil)
	if status != http.StatusOK {
		t.Fatalf("user domain events status = %d payload=%v", status, payload)
	}
	if events, ok := payload["data"].([]any); !ok || len(events) == 0 {
		t.Fatalf("user domain events payload = %+v", payload)
	}
	var tenantHistoryEvent auditdomain.OutboxEvent
	var tenantHistoryPayload []byte
	if err := app.DB.QueryRow(ctx, `SELECT id::text, event_type, aggregate_type, aggregate_id, payload, available_at, attempts
		FROM outbox_events WHERE aggregate_id = $1 AND event_type = 'tenant.created'
		ORDER BY created_at LIMIT 1`, tenantA.ID()).Scan(
		&tenantHistoryEvent.ID, &tenantHistoryEvent.EventType, &tenantHistoryEvent.AggregateType,
		&tenantHistoryEvent.AggregateID, &tenantHistoryPayload, &tenantHistoryEvent.AvailableAt, &tenantHistoryEvent.Attempts,
	); err != nil {
		t.Fatalf("find tenant outbox event: %v", err)
	}
	tenantHistoryEvent.Payload = json.RawMessage(tenantHistoryPayload)
	if err := historyProjector.Handle(ctx, tenantHistoryEvent); err != nil {
		t.Fatalf("project tenant event: %v", err)
	}
	status, payload = apiJSON(t, http.MethodGet, server.URL+"/v1/admin/domain-events?aggregate_type=tenant&aggregate_id="+tenantA.ID(), platformAdminAdminToken, nil)
	if status != http.StatusOK {
		t.Fatalf("tenant domain events status = %d payload=%v", status, payload)
	}
	if events, ok := payload["data"].([]any); !ok || len(events) == 0 {
		t.Fatalf("tenant domain events payload = %+v", payload)
	}
	metricsResponse, err := http.Get(server.URL + "/metrics")
	if err != nil {
		t.Fatalf("get metrics: %v", err)
	}
	metricsBody, err := io.ReadAll(metricsResponse.Body)
	_ = metricsResponse.Body.Close()
	if err != nil {
		t.Fatalf("read metrics: %v", err)
	}
	if metricsResponse.StatusCode != http.StatusOK || !bytes.Contains(metricsBody, []byte("lioniam_outbox_pending")) {
		t.Fatalf("metrics status=%d body=%s", metricsResponse.StatusCode, string(metricsBody))
	}

	// The last platform administrator cannot be removed.
	var platformAdminCount int
	if err := app.DB.QueryRow(ctx, `SELECT COUNT(*) FROM platform_admins`).Scan(&platformAdminCount); err != nil {
		t.Fatalf("count platform admins: %v", err)
	}
	if platformAdminCount == 1 {
		if err := app.Authz.RevokePlatformAdmin(ctx, platformAdmin.ID(), platformAdmin.ID()); err == nil {
			t.Fatal("removing the last platform administrator should fail")
		}
	}
}

func issueUserAccessToken(t *testing.T, app *Application, email, password, clientID, redirectURI, verifier string) string {
	return issueUserAccessTokenWithScope(t, app, email, password, clientID, redirectURI, verifier, "iam.runtime")
}

func issueUserAccessTokenWithScope(t *testing.T, app *Application, email, password, clientID, redirectURI, verifier, scope string) string {
	t.Helper()
	ctx := context.Background()
	login, err := app.Auth.Login(ctx, identityservice.LoginInput{Identifier: email, Password: password, IP: "127.0.0.1"})
	if err != nil {
		t.Fatalf("login %s: %v", email, err)
	}
	challenge := crypto.PKCEChallengeS256(verifier)
	authorizeResult, err := app.OAuthSvc.Authorize(ctx, oauthservice.AuthorizeInput{
		ClientID: clientID, RedirectURI: redirectURI, ResponseType: "code", Scope: scope,
		State: "runtime-state", CodeChallenge: challenge, CodeChallengeMethod: "S256",
	}, login.SessionToken)
	if err != nil {
		t.Fatalf("authorize user token: %v", err)
	}
	location, err := url.Parse(authorizeResult.RedirectURL)
	if err != nil || location.Query().Get("code") == "" {
		t.Fatalf("authorize redirect has no code: %q", authorizeResult.RedirectURL)
	}
	token, err := app.OAuthSvc.Token(ctx, oauthservice.TokenInput{
		GrantType: "authorization_code", Code: location.Query().Get("code"), RedirectURI: redirectURI,
		CodeVerifier: verifier, ClientID: clientID, ClientAuthMethod: "none",
	})
	if err != nil {
		t.Fatalf("exchange user code: %v", err)
	}
	return token.AccessToken
}

func apiJSON(t *testing.T, method, target, token string, body any) (int, map[string]any) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("encode request: %v", err)
		}
		reader = bytes.NewReader(encoded)
	}
	request, err := http.NewRequest(method, target, reader)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatalf("request %s %s: %v", method, target, err)
	}
	defer response.Body.Close()
	var payload map[string]any
	if err := json.NewDecoder(response.Body).Decode(&payload); err != nil {
		t.Fatalf("decode response %s %s: %v", method, target, err)
	}
	return response.StatusCode, payload
}

func dataObject(t *testing.T, payload map[string]any) map[string]any {
	t.Helper()
	data, ok := payload["data"].(map[string]any)
	if !ok {
		t.Fatalf("response data is not an object: %+v", payload)
	}
	return data
}

func tenantEntryFor(value any, tenantID string) map[string]any {
	items, ok := value.([]any)
	if !ok {
		return nil
	}
	for _, item := range items {
		entry, ok := item.(map[string]any)
		if ok && entry["tenant_id"] == tenantID {
			return entry
		}
	}
	return nil
}

func containsAny(value any, target string) bool {
	items, ok := value.([]any)
	if !ok {
		return false
	}
	for _, item := range items {
		if item == target {
			return true
		}
	}
	return false
}
