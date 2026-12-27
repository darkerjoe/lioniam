// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Application domain catalog, event, and value coverage tests
// +----------------------------------------------------------------------
package domain

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/darkerjoe/liongo/ddd/domain/event"
)

func TestApplicationDomainCatalogCoverage(t *testing.T) {
	empty, err := ParseCatalogDraft(nil)
	if err != nil || len(empty.ResourceTypes) != 0 || len(empty.Permissions) != 0 {
		t.Fatalf("empty catalog = %+v, %v", empty, err)
	}
	draft, err := ParseCatalogDraft([]byte(`{"resource_types":[{"key":"workflow","description":"Workflows"}],"permissions":[{"resource":"workflow","action":"read","description":"Read"}]}`))
	if err != nil || len(draft.ResourceTypes) != 1 || len(draft.Permissions) != 1 {
		t.Fatalf("parsed catalog = %+v, %v", draft, err)
	}
	if encoded, err := json.Marshal(draft); err != nil || !strings.Contains(string(encoded), `"resource_types"`) || !strings.Contains(string(encoded), `"permissions"`) {
		t.Fatalf("catalog marshal = %s, %v", encoded, err)
	}
	emptyJSON, err := draft.Copy().MarshalJSON()
	if err != nil {
		t.Fatalf("draft marshal: %v", err)
	}
	_ = emptyJSON
	emptyDraft := CatalogDraft{}
	if encoded, err := emptyDraft.MarshalJSON(); err != nil || string(encoded) != `{}` {
		t.Fatalf("empty draft marshal = %s, %v", encoded, err)
	}
	invalid := []string{
		`{`,
		`{"resource_types":[{"key":"bad key"}]}`,
		`{"resource_types":[{"key":"workflow"},{"key":"workflow"}]}`,
		`{"permissions":[{"resource":"missing","action":"read"}]}`,
		`{"resource_types":[{"key":"workflow"}],"permissions":[{"resource":"workflow","action":"read"},{"resource":"workflow","action":"read"}]}`,
		`{"resource_types":[{"key":"` + strings.Repeat("a", 64400) + `"}]}`,
	}
	for _, raw := range invalid {
		if _, err := ParseCatalogDraft([]byte(raw)); err == nil {
			t.Fatalf("invalid catalog %q must fail", raw)
		}
	}
	copied := draft.Copy()
	copied.ResourceTypes[0].Key = "changed"
	if draft.ResourceTypes[0].Key != "workflow" {
		t.Fatal("CatalogDraft.Copy shares resource types")
	}
}

func TestApplicationDomainEventsAndGettersCoverage(t *testing.T) {
	params := validApplicationParams()
	params.Branding = Branding{DisplayName: "Branded"}
	params.PostLogoutRedirectURIs = []string{"https://client.example.com/logout"}
	app, err := NewApplication(params)
	if err != nil {
		t.Fatalf("new application: %v", err)
	}
	if app.IsSystem() || app.Branding().DisplayName != "Branded" || app.CreatedByUserID() != testUserID || !app.CreatedAt().Equal(testNow) {
		t.Fatalf("application metadata = %+v", app)
	}
	if !app.HasRedirectURI(testRedirect) || app.HasRedirectURI("https://missing.example.com") {
		t.Fatal("HasRedirectURI wrong")
	}
	if !app.HasPostLogoutRedirectURI("https://client.example.com/logout") || app.HasPostLogoutRedirectURI("https://missing.example.com") {
		t.Fatal("HasPostLogoutRedirectURI wrong")
	}
	created := app.RecordCreated(testNow)
	events := created.Events()
	if len(events) != 1 || events[0].GetName() != "ApplicationCreated" || events[0].GetDesc() == "" ||
		!events[0].GetOccurredOn().Equal(testNow) || outboxType(events[0]) != "application.created" {
		t.Fatalf("application created event = %+v", events)
	}
	eventData, ok := events[0].GetAttr().(ApplicationEventData)
	if !ok || eventData.AppID != app.AppID() || eventData.Name != app.Name() {
		t.Fatalf("application event data = %+v", events[0].GetAttr())
	}
	copiedData := eventData.Copy()
	copiedData.AllowedScopes[0] = "changed"
	if eventData.AllowedScopes[0] != "openid" {
		t.Fatal("ApplicationEventData.Copy shares scopes")
	}
	if cleared := created.ClearEvents(); len(cleared.Events()) != 0 || len(created.Events()) != 1 {
		t.Fatal("ClearEvents did not isolate the returned aggregate")
	}
	disabled, err := app.Disable(testNow.Add(time.Hour))
	if err != nil || lastEventName(disabled) != "ApplicationDisabled" {
		t.Fatalf("disable event = %+v, %v", disabled, err)
	}
	enabled, err := disabled.Enable(testNow.Add(2 * time.Hour))
	if err != nil || lastEventName(enabled) != "ApplicationEnabled" {
		t.Fatalf("enable event = %+v, %v", enabled, err)
	}
	for _, check := range []struct {
		event  interface{ Events() []event.Event }
		outbox string
	}{
		{disabled, "application.disabled"},
		{enabled, "application.enabled"},
	} {
		if lastOutboxType(check.event) != check.outbox {
			t.Fatalf("application event outbox = %q, want %q", lastOutboxType(check.event), check.outbox)
		}
	}
	updated, err := app.Update(ApplicationUpdate{
		Name: "Renamed", TokenEndpointAuthMethod: app.TokenEndpointAuthMethod(), RequirePKCE: app.RequirePKCE(),
		AllowedGrantTypes: app.AllowedGrantTypes(), RedirectURIs: app.RedirectURIs(),
		PostLogoutRedirectURIs: app.PostLogoutRedirectURIs(), AllowedScopes: app.AllowedScopes(),
		ClaimPolicy: app.ClaimPolicy(), Branding: app.Branding(), UpdatedAt: testNow.Add(time.Hour),
	})
	if err != nil || lastEventName(updated) != "ApplicationUpdated" || lastOutboxType(updated) != "application.updated" {
		t.Fatalf("application update event = %+v, %v", updated, err)
	}
	for _, secretEvent := range []struct {
		name   string
		event  applicationSecretTestEvent
		outbox string
	}{
		{"ApplicationSecretCreated", NewApplicationSecretCreatedEvent("app", "secret", "prefix", SecretActive, testNow), "application.secret.created"},
		{"ApplicationSecretRetired", NewApplicationSecretRetiredEvent("app", "secret", "prefix", SecretRetired, testNow), "application.secret.retired"},
		{"ApplicationSecretRevoked", NewApplicationSecretRevokedEvent("app", "secret", "prefix", SecretRevoked, testNow), "application.secret.revoked"},
	} {
		if secretEvent.event.GetName() != secretEvent.name || outboxType(secretEvent.event) != secretEvent.outbox ||
			secretEvent.event.GetDesc() == "" || secretEvent.event.GetAttr() == nil ||
			!secretEvent.event.GetOccurredOn().Equal(testNow) {
			t.Fatalf("secret event %s = %+v", secretEvent.name, secretEvent.event)
		}
	}
	request, err := NewApplicationRequest(validRequestParams())
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if len(request.PostLogoutRedirectURIs()) != 0 || len(request.AllowedGrantTypes()) != 1 || len(request.AllowedScopes()) != 1 ||
		!request.CreatedAt().Equal(testNow) || !request.UpdatedAt().Equal(testNow) {
		t.Fatalf("request getters = %+v", request)
	}
	requestCreated := request.RecordCreated(testNow)
	if events := requestCreated.Events(); len(events) != 1 || events[0].GetName() != "ApplicationRequestCreated" ||
		outboxType(events[0]) != "application_request.created" || events[0].GetDesc() == "" ||
		!events[0].GetOccurredOn().Equal(testNow) {
		t.Fatalf("request created events = %+v", requestCreated.Events())
	}
	if data, ok := requestCreated.Events()[0].GetAttr().(ApplicationRequestEventData); !ok || data.RequestID != request.ID() {
		t.Fatalf("request event data = %+v", requestCreated.Events()[0].GetAttr())
	}
	if cleared := requestCreated.ClearEvents(); len(cleared.Events()) != 0 || len(requestCreated.Events()) != 1 {
		t.Fatal("request ClearEvents did not isolate the returned aggregate")
	}
	approved, err := request.Approve(testUserID, testAppID, testNow.Add(time.Hour))
	if err != nil || lastEventName(approved) != "ApplicationRequestApproved" ||
		lastOutboxType(approved) != "application_request.approved" ||
		approved.Events()[len(approved.Events())-1].GetDesc() == "" ||
		approved.Events()[len(approved.Events())-1].GetAttr() == nil {
		t.Fatalf("request approve = %+v, %v", approved, err)
	}
	rejected, err := request.Reject(testUserID, "not eligible", testNow.Add(time.Hour))
	if err != nil || lastEventName(rejected) != "ApplicationRequestRejected" ||
		lastOutboxType(rejected) != "application_request.rejected" ||
		rejected.Events()[len(rejected.Events())-1].GetOccurredOn().IsZero() {
		t.Fatalf("request reject = %+v, %v", rejected, err)
	}
}

func TestApplicationDomainValuesAndClaimPolicyCoverage(t *testing.T) {
	if status, err := ParseStatus(" active "); err != nil || status != StatusActive {
		t.Fatalf("ParseStatus active = %q, %v", status, err)
	}
	if _, err := ParseStatus("unknown"); err == nil {
		t.Fatal("invalid status must fail")
	}
	if clientType, err := ParseClientType("public"); err != nil || clientType != ClientPublic {
		t.Fatalf("ParseClientType = %q, %v", clientType, err)
	}
	if _, err := ParseClientType("unknown"); err == nil {
		t.Fatal("invalid client type must fail")
	}
	if method, err := ParseAuthMethod("none"); err != nil || method != AuthMethodNone {
		t.Fatalf("ParseAuthMethod = %q, %v", method, err)
	}
	if _, err := ParseAuthMethod("unknown"); err == nil {
		t.Fatal("invalid auth method must fail")
	}
	if !IsStandardProfileClaim("name") || IsStandardProfileClaim("email") {
		t.Fatal("standard profile claim classification wrong")
	}
	policy := DefaultClaimPolicy()
	if !policy.AllowsIDToken(ClaimPolicyName) || policy.AllowsIDToken(ClaimPolicyEmail) || !policy.AllowsUserInfo(ClaimPolicyEmail) {
		t.Fatalf("default claim policy = %+v", policy)
	}
	copied := policy.Copy()
	copied.IDToken[0] = "email"
	if policy.IDToken[0] != ClaimPolicyName {
		t.Fatal("ClaimPolicy.Copy shares ID token slice")
	}
	for _, value := range []ClaimPolicy{{}, {IDToken: []string{"name"}, UserInfo: []string{"email"}}} {
		encoded, err := json.Marshal(value)
		if err != nil || !strings.Contains(string(encoded), `"id_token"`) || !strings.Contains(string(encoded), `"userinfo"`) {
			t.Fatalf("claim policy marshal = %s, %v", encoded, err)
		}
	}
}

func outboxType(value any) string {
	event, ok := value.(interface{ OutboxEventType() string })
	if !ok {
		return ""
	}
	return event.OutboxEventType()
}

func lastEventName(value interface{ Events() []event.Event }) string {
	events := value.Events()
	if len(events) == 0 {
		return ""
	}
	return events[len(events)-1].GetName()
}

func lastOutboxType(value interface{ Events() []event.Event }) string {
	events := value.Events()
	if len(events) == 0 {
		return ""
	}
	return outboxType(events[len(events)-1])
}

type applicationSecretTestEvent interface {
	GetName() string
	OutboxEventType() string
	GetDesc() string
	GetAttr() any
	GetOccurredOn() time.Time
}
