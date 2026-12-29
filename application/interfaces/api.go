// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: 应用管理 API：用户接入申请与平台管理员应用/凭据/目录（M4）
// +----------------------------------------------------------------------
package interfaces

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/darkerjoe/liongo/core"
	ddquery "github.com/darkerjoe/liongo/ddd/application/query"
	applicationdomain "github.com/darkerjoe/lioniam/application/domain"
	applicationservice "github.com/darkerjoe/lioniam/application/service"
	oauthservice "github.com/darkerjoe/lioniam/oauth/service"
	"github.com/darkerjoe/lioniam/platform/response"
)

type TokenVerifier interface {
	VerifyAccessToken(ctx context.Context, raw string) (oauthservice.AccessToken, error)
}

type PlatformAdminChecker interface {
	CheckPlatformAdmin(ctx context.Context, userID string) error
}

type API struct {
	Service *applicationservice.Service
	Queries *ddquery.Dispatcher
	Authz   PlatformAdminChecker
	Tokens  TokenVerifier
}

type applicationCreateBody struct {
	Name                    string          `json:"name"`
	Slug                    string          `json:"slug"`
	ClientType              string          `json:"client_type"`
	TokenEndpointAuthMethod string          `json:"token_endpoint_auth_method"`
	AllowedGrantTypes       []string        `json:"allowed_grant_types"`
	RedirectURIs            []string        `json:"redirect_uris"`
	PostLogoutRedirectURIs  []string        `json:"post_logout_redirect_uris"`
	AllowedScopes           []string        `json:"allowed_scopes"`
	AllowedAuthMethods      []string        `json:"allowed_auth_methods"`
	ClaimPolicy             json.RawMessage `json:"claim_policy"`
	Branding                json.RawMessage `json:"branding"`
}

type applicationUpdateBody struct {
	Name                    *string         `json:"name"`
	TokenEndpointAuthMethod *string         `json:"token_endpoint_auth_method"`
	AllowedGrantTypes       *[]string       `json:"allowed_grant_types"`
	RedirectURIs            *[]string       `json:"redirect_uris"`
	PostLogoutRedirectURIs  *[]string       `json:"post_logout_redirect_uris"`
	AllowedScopes           *[]string       `json:"allowed_scopes"`
	AllowedAuthMethods      *[]string       `json:"allowed_auth_methods"`
	ClaimPolicy             json.RawMessage `json:"claim_policy"`
	Branding                json.RawMessage `json:"branding"`
}

type applicationRequestBody struct {
	Name                   string          `json:"name"`
	Slug                   string          `json:"slug"`
	RedirectURIs           []string        `json:"redirect_uris"`
	PostLogoutRedirectURIs []string        `json:"post_logout_redirect_uris"`
	AllowedGrantTypes      []string        `json:"allowed_grant_types"`
	AllowedScopes          []string        `json:"allowed_scopes"`
	PermissionCatalog      json.RawMessage `json:"permission_catalog"`
}

type requestRejectBody struct {
	Reason string `json:"reason"`
}

type resourceTypeBody struct {
	Key         string `json:"key"`
	Description string `json:"description"`
}

type permissionBody struct {
	PermissionKey string `json:"permission_key"`
	ResourceType  string `json:"resource_type"`
	Action        string `json:"action"`
	Description   string `json:"description"`
}

func (a *API) CreateApplicationRequest(ctx context.Context, invocation core.Invocation) (core.Reply, error) {
	if a.Service == nil || a.Tokens == nil {
		return response.Fail(http.StatusServiceUnavailable, 50300, "application service unavailable"), nil
	}
	r, err := rawRequest(invocation)
	if err != nil {
		return response.Fail(http.StatusBadRequest, 40000, err.Error()), nil
	}
	access, err := a.authenticateToken(ctx, r, "iam.runtime", "user")
	if err != nil {
		return a.fail(err), nil
	}
	var body applicationRequestBody
	if err := decodeRequiredJSON(r, &body); err != nil {
		return response.Fail(http.StatusBadRequest, 40000, "invalid request body"), nil
	}
	request, err := a.Service.CreateRequest(ctx, applicationservice.CreateRequestInput{
		ApplicantUserID: access.SubjectID, Name: body.Name, Slug: body.Slug,
		RedirectURIs: body.RedirectURIs, PostLogoutRedirectURIs: body.PostLogoutRedirectURIs,
		AllowedGrantTypes: body.AllowedGrantTypes, AllowedScopes: body.AllowedScopes,
		PermissionCatalog: body.PermissionCatalog,
	})
	if err != nil {
		return a.fail(err), nil
	}
	return response.OK(requestResponse(request)), nil
}

func (a *API) AdminApplicationsCollection(ctx context.Context, invocation core.Invocation) (core.Reply, error) {
	if a.Service == nil || a.Tokens == nil {
		return response.Fail(http.StatusServiceUnavailable, 50300, "application service unavailable"), nil
	}
	r, err := rawRequest(invocation)
	if err != nil {
		return response.Fail(http.StatusBadRequest, 40000, err.Error()), nil
	}
	access, err := a.authenticateAdmin(ctx, r)
	if err != nil {
		return a.fail(err), nil
	}
	switch r.Method {
	case http.MethodGet:
		page, size, err := parsePagination(r)
		if err != nil {
			return response.Fail(http.StatusBadRequest, 40000, err.Error()), nil
		}
		if a.Queries != nil {
			result, queryErr := ddquery.DispatchTyped[applicationservice.ListApplicationsQuery, applicationservice.ListApplicationsResult](ctx, a.Queries, applicationservice.ListApplicationsQuery{
				Status: r.URL.Query().Get("status"), Limit: size, Offset: (page - 1) * size,
			})
			if queryErr != nil {
				return a.fail(queryErr), nil
			}
			return pageReply(result.Items, page, size, result.Total), nil
		}
		apps, total, err := a.Service.ListApplications(ctx, r.URL.Query().Get("status"), size, (page-1)*size)
		if err != nil {
			return a.fail(err), nil
		}
		items := make([]map[string]any, 0, len(apps))
		for _, app := range apps {
			items = append(items, applicationResponse(app))
		}
		return pageReply(items, page, size, total), nil
	case http.MethodPost:
		var body applicationCreateBody
		if err := decodeRequiredJSON(r, &body); err != nil {
			return response.Fail(http.StatusBadRequest, 40000, "invalid request body"), nil
		}
		claimPolicy, err := applicationdomain.ParseClaimPolicy(body.ClaimPolicy)
		if err != nil {
			return a.fail(err), nil
		}
		branding, err := applicationdomain.ParseBranding(body.Branding)
		if err != nil {
			return a.fail(err), nil
		}
		app, secret, err := a.Service.Create(ctx, applicationservice.CreateInput{
			Name: body.Name, Slug: body.Slug, ClientType: applicationdomain.ClientType(body.ClientType),
			TokenEndpointAuthMethod: applicationdomain.AuthMethod(body.TokenEndpointAuthMethod),
			AllowedGrantTypes:       body.AllowedGrantTypes, RedirectURIs: body.RedirectURIs,
			PostLogoutRedirectURIs: body.PostLogoutRedirectURIs, AllowedScopes: body.AllowedScopes,
			AllowedAuthMethods: body.AllowedAuthMethods,
			ClaimPolicy:        &claimPolicy, Branding: branding, CreatedByUserID: access.SubjectID,
		})
		if err != nil {
			return a.fail(err), nil
		}
		return response.OK(createdApplicationResponse(app, secret)), nil
	default:
		return response.Fail(http.StatusMethodNotAllowed, 40500, "method not allowed"), nil
	}
}

func (a *API) AdminApplicationItem(ctx context.Context, invocation core.Invocation) (core.Reply, error) {
	if a.Service == nil || a.Tokens == nil {
		return response.Fail(http.StatusServiceUnavailable, 50300, "application service unavailable"), nil
	}
	r, err := rawRequest(invocation)
	if err != nil {
		return response.Fail(http.StatusBadRequest, 40000, err.Error()), nil
	}
	access, err := a.authenticateAdmin(ctx, r)
	if err != nil {
		return a.fail(err), nil
	}
	appID := pathParam(invocation, "app_id")
	switch r.Method {
	case http.MethodGet:
		app, err := a.Service.FindByID(ctx, appID)
		if err != nil {
			return a.fail(err), nil
		}
		return response.OK(applicationResponse(app)), nil
	case http.MethodPatch:
		current, err := a.Service.FindByID(ctx, appID)
		if err != nil {
			return a.fail(err), nil
		}
		var body applicationUpdateBody
		if err := decodeRequiredJSON(r, &body); err != nil {
			return response.Fail(http.StatusBadRequest, 40000, "invalid request body"), nil
		}
		input := applicationservice.UpdateClientInput{
			AppID: appID, Name: current.Name(), TokenEndpointAuthMethod: current.TokenEndpointAuthMethod(),
			AllowedGrantTypes: current.AllowedGrantTypes(), RedirectURIs: current.RedirectURIs(),
			PostLogoutRedirectURIs: current.PostLogoutRedirectURIs(), AllowedScopes: current.AllowedScopes(),
			AllowedAuthMethods: current.AllowedAuthMethods(),
			Branding:           current.Branding(),
		}
		if body.Name != nil {
			input.Name = *body.Name
		}
		if body.TokenEndpointAuthMethod != nil {
			input.TokenEndpointAuthMethod = applicationdomain.AuthMethod(*body.TokenEndpointAuthMethod)
		}
		if body.AllowedGrantTypes != nil {
			input.AllowedGrantTypes = *body.AllowedGrantTypes
		}
		if body.RedirectURIs != nil {
			input.RedirectURIs = *body.RedirectURIs
		}
		if body.PostLogoutRedirectURIs != nil {
			input.PostLogoutRedirectURIs = *body.PostLogoutRedirectURIs
		}
		if body.AllowedScopes != nil {
			input.AllowedScopes = *body.AllowedScopes
		}
		if body.AllowedAuthMethods != nil {
			input.AllowedAuthMethods = *body.AllowedAuthMethods
		}
		if len(body.ClaimPolicy) > 0 {
			claimPolicy, err := applicationdomain.ParseClaimPolicy(body.ClaimPolicy)
			if err != nil {
				return a.fail(err), nil
			}
			input.ClaimPolicy = &claimPolicy
		}
		if len(body.Branding) > 0 {
			branding, err := applicationdomain.ParseBranding(body.Branding)
			if err != nil {
				return a.fail(err), nil
			}
			input.Branding = branding
		}
		input.ActorUserID = access.SubjectID
		app, err := a.Service.UpdateClient(ctx, input)
		if err != nil {
			return a.fail(err), nil
		}
		return response.OK(applicationResponse(app)), nil
	default:
		return response.Fail(http.StatusMethodNotAllowed, 40500, "method not allowed"), nil
	}
}

func (a *API) AdminApplicationEvents(ctx context.Context, invocation core.Invocation) (core.Reply, error) {
	if a.Service == nil || a.Tokens == nil {
		return response.Fail(http.StatusServiceUnavailable, 50300, "application service unavailable"), nil
	}
	r, err := rawRequest(invocation)
	if err != nil {
		return response.Fail(http.StatusBadRequest, 40000, err.Error()), nil
	}
	if _, err := a.authenticateAdmin(ctx, r); err != nil {
		return a.fail(err), nil
	}
	appID := pathParam(invocation, "app_id")
	if _, err := a.Service.FindByID(ctx, appID); err != nil {
		return a.fail(err), nil
	}
	page, size, err := parsePagination(r)
	if err != nil {
		return response.Fail(http.StatusBadRequest, 40000, err.Error()), nil
	}
	eventType := strings.TrimSpace(r.URL.Query().Get("event_type"))
	if a.Queries != nil {
		result, queryErr := ddquery.DispatchTyped[applicationservice.ListApplicationEventsQuery, applicationservice.ListApplicationEventsResult](ctx, a.Queries, applicationservice.ListApplicationEventsQuery{
			AppID: appID, EventType: eventType, Limit: size, Offset: (page - 1) * size,
		})
		if queryErr != nil {
			return a.fail(queryErr), nil
		}
		return pageReply(result.Items, page, size, result.Total), nil
	}
	events, total, err := a.Service.ListApplicationEvents(ctx, appID, eventType, size, (page-1)*size)
	if err != nil {
		return a.fail(err), nil
	}
	items := make([]map[string]any, 0, len(events))
	for _, event := range events {
		items = append(items, applicationEventResponse(event))
	}
	return pageReply(items, page, size, total), nil
}

func eventHistoryResponse(event applicationdomain.EventHistoryRecord) map[string]any {
	return map[string]any{
		"event_id": event.EventID, "aggregate_type": event.AggregateType, "aggregate_id": event.AggregateID,
		"event_type": event.EventType, "payload": json.RawMessage(event.Payload),
		"occurred_at": event.OccurredAt, "projected_at": event.ProjectedAt,
	}
}

func applicationEventResponse(event applicationdomain.EventHistoryRecord) map[string]any {
	response := eventHistoryResponse(event)
	response["app_id"] = event.AggregateID
	return response
}

func (a *API) AdminDomainEvents(ctx context.Context, invocation core.Invocation) (core.Reply, error) {
	if a.Service == nil || a.Tokens == nil {
		return response.Fail(http.StatusServiceUnavailable, 50300, "application service unavailable"), nil
	}
	r, err := rawRequest(invocation)
	if err != nil {
		return response.Fail(http.StatusBadRequest, 40000, err.Error()), nil
	}
	if _, err := a.authenticateAdmin(ctx, r); err != nil {
		return a.fail(err), nil
	}
	aggregateType := strings.TrimSpace(r.URL.Query().Get("aggregate_type"))
	aggregateID := strings.TrimSpace(r.URL.Query().Get("aggregate_id"))
	switch aggregateType {
	case "application", "application_request", "user", "tenant":
	default:
		return response.Fail(http.StatusBadRequest, 40000, "aggregate_type is invalid"), nil
	}
	if aggregateID == "" {
		return response.Fail(http.StatusBadRequest, 40000, "aggregate_id is required"), nil
	}
	page, size, err := parsePagination(r)
	if err != nil {
		return response.Fail(http.StatusBadRequest, 40000, err.Error()), nil
	}
	eventType := strings.TrimSpace(r.URL.Query().Get("event_type"))
	events, total, err := a.Service.ListAggregateEvents(ctx, aggregateType, aggregateID, eventType, size, (page-1)*size)
	if err != nil {
		return a.fail(err), nil
	}
	items := make([]map[string]any, 0, len(events))
	for _, event := range events {
		items = append(items, eventHistoryResponse(event))
	}
	return pageReply(items, page, size, total), nil
}

func (a *API) AdminApplicationRequestEvents(ctx context.Context, invocation core.Invocation) (core.Reply, error) {
	if a.Service == nil || a.Tokens == nil {
		return response.Fail(http.StatusServiceUnavailable, 50300, "application service unavailable"), nil
	}
	r, err := rawRequest(invocation)
	if err != nil {
		return response.Fail(http.StatusBadRequest, 40000, err.Error()), nil
	}
	if _, err := a.authenticateAdmin(ctx, r); err != nil {
		return a.fail(err), nil
	}
	requestID := pathParam(invocation, "id")
	if _, err := a.Service.GetRequest(ctx, requestID); err != nil {
		return a.fail(err), nil
	}
	page, size, err := parsePagination(r)
	if err != nil {
		return response.Fail(http.StatusBadRequest, 40000, err.Error()), nil
	}
	eventType := strings.TrimSpace(r.URL.Query().Get("event_type"))
	events, total, err := a.Service.ListAggregateEvents(ctx, "application_request", requestID, eventType, size, (page-1)*size)
	if err != nil {
		return a.fail(err), nil
	}
	items := make([]map[string]any, 0, len(events))
	for _, event := range events {
		items = append(items, eventHistoryResponse(event))
	}
	return pageReply(items, page, size, total), nil
}

func (a *API) AdminDisableApplication(ctx context.Context, invocation core.Invocation) (core.Reply, error) {
	return a.setApplicationStatus(ctx, invocation, applicationdomain.StatusDisabled)
}

func (a *API) AdminEnableApplication(ctx context.Context, invocation core.Invocation) (core.Reply, error) {
	return a.setApplicationStatus(ctx, invocation, applicationdomain.StatusActive)
}

func (a *API) setApplicationStatus(ctx context.Context, invocation core.Invocation, status applicationdomain.Status) (core.Reply, error) {
	if a.Service == nil || a.Tokens == nil {
		return response.Fail(http.StatusServiceUnavailable, 50300, "application service unavailable"), nil
	}
	r, err := rawRequest(invocation)
	if err != nil {
		return response.Fail(http.StatusBadRequest, 40000, err.Error()), nil
	}
	access, err := a.authenticateAdmin(ctx, r)
	if err != nil {
		return a.fail(err), nil
	}
	app, err := a.Service.SetApplicationStatus(ctx, pathParam(invocation, "app_id"), status, access.SubjectID)
	if err != nil {
		return a.fail(err), nil
	}
	return response.OK(applicationResponse(app)), nil
}

func (a *API) AdminSecretsCollection(ctx context.Context, invocation core.Invocation) (core.Reply, error) {
	if a.Service == nil || a.Tokens == nil {
		return response.Fail(http.StatusServiceUnavailable, 50300, "application service unavailable"), nil
	}
	r, err := rawRequest(invocation)
	if err != nil {
		return response.Fail(http.StatusBadRequest, 40000, err.Error()), nil
	}
	access, err := a.authenticateAdmin(ctx, r)
	if err != nil {
		return a.fail(err), nil
	}
	appID := pathParam(invocation, "app_id")
	switch r.Method {
	case http.MethodGet:
		secrets, err := a.Service.ListSecrets(ctx, appID)
		if err != nil {
			return a.fail(err), nil
		}
		items := make([]map[string]any, 0, len(secrets))
		for _, secret := range secrets {
			items = append(items, secretResponse(secret))
		}
		return response.OK(items), nil
	case http.MethodPost:
		created, err := a.Service.CreateSecret(ctx, appID, access.SubjectID)
		if err != nil {
			return a.fail(err), nil
		}
		return response.OK(map[string]any{"secret": secretResponse(created.Secret), "app_secret": created.RawSecret}), nil
	default:
		return response.Fail(http.StatusMethodNotAllowed, 40500, "method not allowed"), nil
	}
}

func (a *API) AdminSecretRetire(ctx context.Context, invocation core.Invocation) (core.Reply, error) {
	return a.changeSecretStatus(ctx, invocation, "retire")
}

func (a *API) AdminSecretRevoke(ctx context.Context, invocation core.Invocation) (core.Reply, error) {
	return a.changeSecretStatus(ctx, invocation, "revoke")
}

func (a *API) changeSecretStatus(ctx context.Context, invocation core.Invocation, action string) (core.Reply, error) {
	if a.Service == nil || a.Tokens == nil {
		return response.Fail(http.StatusServiceUnavailable, 50300, "application service unavailable"), nil
	}
	r, err := rawRequest(invocation)
	if err != nil {
		return response.Fail(http.StatusBadRequest, 40000, err.Error()), nil
	}
	access, err := a.authenticateAdmin(ctx, r)
	if err != nil {
		return a.fail(err), nil
	}
	appID := pathParam(invocation, "app_id")
	secretID := pathParam(invocation, "secret_id")
	if action == "retire" {
		err = a.Service.RetireSecret(ctx, appID, secretID, access.SubjectID)
	} else {
		err = a.Service.RevokeSecret(ctx, appID, secretID, access.SubjectID)
	}
	if err != nil {
		return a.fail(err), nil
	}
	return response.OK(map[string]any{}), nil
}

func (a *API) AdminResourceTypeCreate(ctx context.Context, invocation core.Invocation) (core.Reply, error) {
	if a.Service == nil || a.Tokens == nil {
		return response.Fail(http.StatusServiceUnavailable, 50300, "application service unavailable"), nil
	}
	r, err := rawRequest(invocation)
	if err != nil {
		return response.Fail(http.StatusBadRequest, 40000, err.Error()), nil
	}
	access, err := a.authenticateAdmin(ctx, r)
	if err != nil {
		return a.fail(err), nil
	}
	switch r.Method {
	case http.MethodGet:
		resourceTypes, err := a.Service.ListResourceTypes(ctx, pathParam(invocation, "app_id"))
		if err != nil {
			return a.fail(err), nil
		}
		items := make([]map[string]any, 0, len(resourceTypes))
		for _, resourceType := range resourceTypes {
			items = append(items, resourceTypeResponse(resourceType))
		}
		return response.OK(items), nil
	case http.MethodPost:
		var body resourceTypeBody
		if err := decodeRequiredJSON(r, &body); err != nil {
			return response.Fail(http.StatusBadRequest, 40000, "invalid request body"), nil
		}
		resourceType, err := a.Service.RegisterResourceType(ctx, applicationservice.RegisterResourceTypeInput{
			AppID: pathParam(invocation, "app_id"), Key: body.Key, Description: body.Description, ActorUserID: access.SubjectID,
		})
		if err != nil {
			return a.fail(err), nil
		}
		return response.OK(resourceTypeResponse(resourceType)), nil
	default:
		return response.Fail(http.StatusMethodNotAllowed, 40500, "method not allowed"), nil
	}
}

func (a *API) AdminPermissionCreate(ctx context.Context, invocation core.Invocation) (core.Reply, error) {
	if a.Service == nil || a.Tokens == nil {
		return response.Fail(http.StatusServiceUnavailable, 50300, "application service unavailable"), nil
	}
	r, err := rawRequest(invocation)
	if err != nil {
		return response.Fail(http.StatusBadRequest, 40000, err.Error()), nil
	}
	access, err := a.authenticateAdmin(ctx, r)
	if err != nil {
		return a.fail(err), nil
	}
	appID := pathParam(invocation, "app_id")
	app, err := a.Service.FindByID(ctx, appID)
	if err != nil {
		return a.fail(err), nil
	}
	var body permissionBody
	if err := decodeRequiredJSON(r, &body); err != nil {
		return response.Fail(http.StatusBadRequest, 40000, "invalid request body"), nil
	}
	prefix := app.Slug() + "."
	if !strings.HasPrefix(body.ResourceType, prefix) {
		return a.fail(applicationdomain.ErrInvalidCatalog), nil
	}
	resourceKey := strings.TrimPrefix(body.ResourceType, prefix)
	if strings.TrimSpace(body.Action) == "" || body.PermissionKey != body.ResourceType+"."+body.Action {
		return a.fail(applicationdomain.ErrInvalidCatalog), nil
	}
	permission, err := a.Service.RegisterPermission(ctx, applicationservice.RegisterPermissionInput{
		AppID: appID, ResourceKey: resourceKey, Action: body.Action, Description: body.Description, ActorUserID: access.SubjectID,
	})
	if err != nil {
		return a.fail(err), nil
	}
	return response.OK(permissionResponse(permission)), nil
}

func (a *API) AdminRequestsCollection(ctx context.Context, invocation core.Invocation) (core.Reply, error) {
	if a.Service == nil || a.Tokens == nil {
		return response.Fail(http.StatusServiceUnavailable, 50300, "application service unavailable"), nil
	}
	r, err := rawRequest(invocation)
	if err != nil {
		return response.Fail(http.StatusBadRequest, 40000, err.Error()), nil
	}
	if _, err := a.authenticateAdmin(ctx, r); err != nil {
		return a.fail(err), nil
	}
	if r.Method != http.MethodGet {
		return response.Fail(http.StatusMethodNotAllowed, 40500, "method not allowed"), nil
	}
	page, size, err := parsePagination(r)
	if err != nil {
		return response.Fail(http.StatusBadRequest, 40000, err.Error()), nil
	}
	status := strings.TrimSpace(r.URL.Query().Get("status"))
	if a.Queries != nil {
		result, queryErr := ddquery.DispatchTyped[applicationservice.ListApplicationRequestsQuery, applicationservice.ListApplicationRequestsResult](ctx, a.Queries, applicationservice.ListApplicationRequestsQuery{
			Status: status, Limit: size, Offset: (page - 1) * size,
		})
		if queryErr != nil {
			return a.fail(queryErr), nil
		}
		return pageReply(result.Items, page, size, result.Total), nil
	}
	requests, total, err := a.Service.ListRequestsPage(ctx, applicationdomain.RequestStatus(status), size, (page-1)*size)
	if err != nil {
		return a.fail(err), nil
	}
	items := make([]map[string]any, 0, len(requests))
	for _, request := range requests {
		items = append(items, requestResponse(request))
	}
	return pageReply(items, page, size, total), nil
}

func (a *API) AdminRequestApprove(ctx context.Context, invocation core.Invocation) (core.Reply, error) {
	if a.Service == nil || a.Tokens == nil {
		return response.Fail(http.StatusServiceUnavailable, 50300, "application service unavailable"), nil
	}
	r, err := rawRequest(invocation)
	if err != nil {
		return response.Fail(http.StatusBadRequest, 40000, err.Error()), nil
	}
	access, err := a.authenticateAdmin(ctx, r)
	if err != nil {
		return a.fail(err), nil
	}
	result, err := a.Service.ApproveRequest(ctx, applicationservice.ApproveRequestInput{
		RequestID: pathParam(invocation, "id"), ReviewerUserID: access.SubjectID,
	})
	if err != nil {
		return a.fail(err), nil
	}
	return response.OK(createdApplicationResponse(result.App, result.Secret)), nil
}

func (a *API) AdminRequestReject(ctx context.Context, invocation core.Invocation) (core.Reply, error) {
	if a.Service == nil || a.Tokens == nil {
		return response.Fail(http.StatusServiceUnavailable, 50300, "application service unavailable"), nil
	}
	r, err := rawRequest(invocation)
	if err != nil {
		return response.Fail(http.StatusBadRequest, 40000, err.Error()), nil
	}
	access, err := a.authenticateAdmin(ctx, r)
	if err != nil {
		return a.fail(err), nil
	}
	var body requestRejectBody
	if err := decodeRequiredJSON(r, &body); err != nil {
		return response.Fail(http.StatusBadRequest, 40000, "invalid request body"), nil
	}
	requestID := pathParam(invocation, "id")
	if err := a.Service.RejectRequest(ctx, applicationservice.RejectRequestInput{
		RequestID: requestID, ReviewerUserID: access.SubjectID, Reason: body.Reason,
	}); err != nil {
		return a.fail(err), nil
	}
	request, err := a.Service.GetRequest(ctx, requestID)
	if err != nil {
		return a.fail(err), nil
	}
	return response.OK(requestResponse(request)), nil
}

func (a *API) authenticateAdmin(ctx context.Context, r *http.Request) (oauthservice.AccessToken, error) {
	access, err := a.authenticateToken(ctx, r, "iam.admin", "user")
	if err != nil {
		return oauthservice.AccessToken{}, err
	}
	if a.Authz == nil {
		return oauthservice.AccessToken{}, errForbidden
	}
	if err := a.Authz.CheckPlatformAdmin(ctx, access.SubjectID); err != nil {
		return oauthservice.AccessToken{}, errForbidden
	}
	return access, nil
}

func (a *API) authenticateToken(ctx context.Context, r *http.Request, scope, subjectType string) (oauthservice.AccessToken, error) {
	header := r.Header.Get("Authorization")
	if !strings.HasPrefix(strings.ToLower(header), "bearer ") {
		return oauthservice.AccessToken{}, errUnauthorized
	}
	token, err := a.Tokens.VerifyAccessToken(ctx, strings.TrimSpace(header[len("Bearer "):]))
	if err != nil {
		return oauthservice.AccessToken{}, errUnauthorized
	}
	if token.SubjectType != subjectType || !hasScope(token.Scope, scope) {
		return oauthservice.AccessToken{}, errForbidden
	}
	return token, nil
}

var (
	errUnauthorized = errors.New("unauthorized")
	errForbidden    = errors.New("forbidden")
)

func (a *API) fail(err error) core.Reply {
	if reply, ok := response.FailDomain(err); ok {
		return reply
	}
	switch {
	case errors.Is(err, errUnauthorized):
		return response.Fail(http.StatusUnauthorized, 40100, "未认证或令牌无效")
	case errors.Is(err, errForbidden), errors.Is(err, applicationdomain.ErrForbidden), errors.Is(err, applicationdomain.ErrSelfReview):
		return response.Fail(http.StatusForbidden, 40300, "无权限执行该操作")
	case errors.Is(err, applicationdomain.ErrNotFound), errors.Is(err, applicationdomain.ErrRequestNotFound), errors.Is(err, applicationdomain.ErrSecretNotFound):
		return response.Fail(http.StatusNotFound, 40400, "资源不存在")
	case errors.Is(err, applicationdomain.ErrAlreadyExists):
		return response.Fail(http.StatusConflict, 44003, "资源已存在")
	case errors.Is(err, applicationdomain.ErrInvalidState):
		return response.Fail(http.StatusConflict, 45001, "申请状态已变更")
	case errors.Is(err, applicationdomain.ErrInvalidCatalog):
		return response.Fail(http.StatusBadRequest, 43005, "权限键或资源类型未登记")
	default:
		return response.Fail(http.StatusBadRequest, 40000, "请求参数无效")
	}
}

func rawRequest(invocation core.Invocation) (*http.Request, error) {
	value, ok := invocation.Attributes["api.request"]
	if !ok {
		return nil, errors.New("http request is unavailable")
	}
	r, ok := value.(*http.Request)
	if !ok || r == nil {
		return nil, errors.New("http request is unavailable")
	}
	return r, nil
}

func pathParam(invocation core.Invocation, name string) string {
	if params, ok := invocation.Payload.(map[string]string); ok {
		return params[name]
	}
	return ""
}

func decodeRequiredJSON(r *http.Request, target any) error {
	decoder := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	if err := decoder.Decode(target); err != nil {
		return err
	}
	return nil
}

func parsePagination(r *http.Request) (int, int, error) {
	page, size := 1, 20
	if value := strings.TrimSpace(r.URL.Query().Get("page")); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed < 1 {
			return 0, 0, fmt.Errorf("invalid page")
		}
		page = parsed
	}
	if value := strings.TrimSpace(r.URL.Query().Get("size")); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed < 1 || parsed > 100 {
			return 0, 0, fmt.Errorf("invalid size")
		}
		size = parsed
	}
	return page, size, nil
}

func pageReply(items any, page, size int, total int64) core.Reply {
	pages := 0
	if total > 0 {
		pages = int((total + int64(size) - 1) / int64(size))
	}
	return core.Reply{
		Data: core.Envelope{
			Code: 0, Message: "ok", Data: items,
			Meta: &core.PageMeta{Page: page, Size: size, Total: total, Pages: pages},
		},
		Attributes: map[string]any{"api.status": http.StatusOK},
	}
}

func hasScope(scope, wanted string) bool {
	for _, item := range strings.Fields(scope) {
		if item == wanted {
			return true
		}
	}
	return false
}

func applicationResponse(app applicationdomain.Application) map[string]any {
	var clientType any
	if app.ClientType() != "" {
		clientType = app.ClientType()
	}
	var authMethod any
	if app.TokenEndpointAuthMethod() != "" {
		authMethod = app.TokenEndpointAuthMethod()
	}
	var createdBy any
	if app.CreatedByUserID() != "" {
		createdBy = app.CreatedByUserID()
	}
	branding, err := json.Marshal(app.Branding())
	if err != nil {
		branding = []byte(`{}`)
	}
	claimPolicy, err := json.Marshal(app.ClaimPolicy())
	if err != nil {
		claimPolicy = []byte(`{}`)
	}
	return map[string]any{
		"app_id": app.AppID(), "slug": app.Slug(), "name": app.Name(), "status": app.Status(),
		"is_system": app.IsSystem(), "client_type": clientType, "token_endpoint_auth_method": authMethod,
		"allowed_grant_types": app.AllowedGrantTypes(), "redirect_uris": app.RedirectURIs(),
		"post_logout_redirect_uris": app.PostLogoutRedirectURIs(), "allowed_scopes": app.AllowedScopes(),
		"allowed_auth_methods": app.AllowedAuthMethods(),
		"claim_policy":         json.RawMessage(claimPolicy), "branding": json.RawMessage(branding), "created_by_user_id": createdBy,
		"created_at": app.CreatedAt(), "updated_at": app.UpdatedAt(),
	}
}

func createdApplicationResponse(app applicationdomain.Application, secret string) map[string]any {
	var appSecret any
	if secret != "" {
		appSecret = secret
	}
	return map[string]any{"application": applicationResponse(app), "app_secret": appSecret}
}

func secretResponse(secret applicationservice.SecretView) map[string]any {
	var createdBy any
	if secret.CreatedByUserID != "" {
		createdBy = secret.CreatedByUserID
	}
	return map[string]any{
		"id": secret.ID, "app_id": secret.AppID, "secret_prefix": secret.SecretPrefix,
		"status": secret.Status, "created_at": secret.CreatedAt, "expires_at": secret.ExpiresAt,
		"retired_at": secret.RetiredAt, "created_by_user_id": createdBy,
	}
}

func requestResponse(request applicationdomain.ApplicationRequest) map[string]any {
	catalog, err := json.Marshal(request.PermissionCatalog())
	if err != nil {
		catalog = []byte(`{}`)
	}
	var reviewer any
	if request.ReviewerUserID() != "" {
		reviewer = request.ReviewerUserID()
	}
	var rejectReason any
	if request.RejectReason() != "" {
		rejectReason = request.RejectReason()
	}
	var createdApp any
	if request.CreatedAppID() != "" {
		createdApp = request.CreatedAppID()
	}
	return map[string]any{
		"id": request.ID(), "applicant_user_id": request.ApplicantUserID(), "name": request.Name(),
		"slug": request.Slug(), "redirect_uris": request.RedirectURIs(),
		"post_logout_redirect_uris": request.PostLogoutRedirectURIs(),
		"allowed_grant_types":       request.AllowedGrantTypes(), "allowed_scopes": request.AllowedScopes(),
		"permission_catalog": json.RawMessage(catalog), "status": request.Status(), "reviewer_user_id": reviewer,
		"reviewed_at": request.ReviewedAt(), "reject_reason": rejectReason,
		"created_app_id": createdApp, "created_at": request.CreatedAt(), "updated_at": request.UpdatedAt(),
	}
}

func resourceTypeResponse(resourceType applicationdomain.ResourceType) map[string]any {
	return map[string]any{
		"id": resourceType.ID, "app_id": resourceType.AppID, "key": resourceType.Key,
		"description": resourceType.Description, "created_at": resourceType.CreatedAt,
	}
}

func permissionResponse(permission applicationdomain.Permission) map[string]any {
	return map[string]any{
		"id": permission.ID, "app_id": permission.AppID, "permission_key": permission.PermissionKey,
		"resource_type": permission.ResourceType, "action": permission.Action,
		"description": permission.Description, "created_at": permission.CreatedAt,
	}
}
