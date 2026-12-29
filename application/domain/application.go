// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM application/domain/application
// +----------------------------------------------------------------------
package domain

import (
	"context"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/darkerjoe/liongo/ddd/domain/event"
	platformdomain "github.com/darkerjoe/lioniam/platform/domain"
	"github.com/google/uuid"
)

// Application 是应用/OAuth 客户端聚合根。字段保持私有，所有修改必须经过构造函数、
// Update 或状态转换方法，从而保证组合约束不能被外部绕过。
type Application struct {
	appID                   string
	slug                    string
	name                    string
	status                  Status
	isSystem                bool
	clientType              ClientType
	tokenEndpointAuthMethod AuthMethod
	requirePKCE             bool
	allowedGrantTypes       []string
	redirectURIs            []string
	postLogoutRedirectURIs  []string
	allowedScopes           []string
	allowedAuthMethods      []string
	claimPolicy             ClaimPolicy
	branding                Branding
	createdByUserID         string
	createdAt               time.Time
	updatedAt               time.Time
	events                  []event.Event
}

// NewApplicationParams 是创建或从仓储重建聚合根所需的完整状态下快照。
type NewApplicationParams struct {
	AppID                   string
	Slug                    string
	Name                    string
	Status                  Status
	IsSystem                bool
	ClientType              ClientType
	TokenEndpointAuthMethod AuthMethod
	RequirePKCE             bool
	AllowedGrantTypes       []string
	RedirectURIs            []string
	PostLogoutRedirectURIs  []string
	AllowedScopes           []string
	AllowedAuthMethods      []string
	ClaimPolicy             ClaimPolicy
	Branding                Branding
	CreatedByUserID         string
	CreatedAt               time.Time
	UpdatedAt               time.Time
}

// ApplicationUpdate 描述应用可变字段的完整新值。
type ApplicationUpdate struct {
	Name                    string
	TokenEndpointAuthMethod AuthMethod
	RequirePKCE             bool
	AllowedGrantTypes       []string
	RedirectURIs            []string
	PostLogoutRedirectURIs  []string
	AllowedScopes           []string
	AllowedAuthMethods      []string
	ClaimPolicy             ClaimPolicy
	Branding                Branding
	UpdatedAt               time.Time
}

// NewApplication 创建或重建应用聚合根，并对所有不变量做校验。
func NewApplication(params NewApplicationParams) (Application, error) {
	app := Application{
		appID:                   strings.TrimSpace(params.AppID),
		name:                    strings.TrimSpace(params.Name),
		status:                  params.Status,
		isSystem:                params.IsSystem,
		clientType:              params.ClientType,
		tokenEndpointAuthMethod: params.TokenEndpointAuthMethod,
		requirePKCE:             params.RequirePKCE,
		allowedGrantTypes:       normalizeStrings(params.AllowedGrantTypes),
		redirectURIs:            normalizeStrings(params.RedirectURIs),
		postLogoutRedirectURIs:  normalizeStrings(params.PostLogoutRedirectURIs),
		allowedScopes:           normalizeStrings(params.AllowedScopes),
		allowedAuthMethods:      normalizeAuthMethods(params.AllowedAuthMethods),
		claimPolicy:             params.ClaimPolicy.Copy(),
		branding:                params.Branding,
		createdByUserID:         strings.TrimSpace(params.CreatedByUserID),
		createdAt:               params.CreatedAt,
		updatedAt:               params.UpdatedAt,
	}
	slug, err := ParseSlug(params.Slug, params.IsSystem)
	if err != nil {
		return Application{}, err
	}
	app.slug = slug
	if err := app.validate(); err != nil {
		return Application{}, err
	}
	return app, nil
}

func (a Application) validate() error {
	if _, err := uuid.Parse(a.appID); err != nil {
		return platformdomain.Validation("app_id", "application.id.invalid", "app_id must be a UUID")
	}
	if count := utf8.RuneCountInString(a.name); count < 1 || count > 100 {
		return platformdomain.Validation("name", "application.name.invalid", "application name must be 1-100 characters")
	}
	if a.slug == "" || len(a.slug) > maxSlugLength {
		return platformdomain.Validation("slug", "application.slug.invalid", "application slug must be 1-64 characters")
	}
	if a.status != StatusActive && a.status != StatusDisabled {
		return platformdomain.Validation("status", "application.status.invalid", "invalid application status")
	}
	if a.createdAt.IsZero() || a.updatedAt.IsZero() {
		return platformdomain.Validation("created_at", "application.timestamp.required", "application timestamps are required")
	}
	if a.updatedAt.Before(a.createdAt) {
		return platformdomain.Validation("updated_at", "application.timestamp.invalid", "updated_at must not be before created_at")
	}
	if a.createdByUserID != "" {
		if _, err := uuid.Parse(a.createdByUserID); err != nil {
			return platformdomain.Validation("created_by_user_id", "application.created_by.invalid", "created_by_user_id must be a UUID")
		}
	}
	if err := a.claimPolicy.Validate(); err != nil {
		return err
	}
	if err := a.branding.Validate(); err != nil {
		return err
	}
	if a.isSystem {
		// 内建 iam 应用用于承载权限目录，不是 OAuth 客户端，因此允许空客户端字段。
		return nil
	}

	clientType, err := ParseClientType(string(a.clientType))
	if err != nil {
		return err
	}
	authMethod, err := ParseAuthMethod(string(a.tokenEndpointAuthMethod))
	if err != nil {
		return err
	}
	if clientType == ClientPublic {
		if authMethod != AuthMethodNone {
			return platformdomain.Validation("token_endpoint_auth_method", "application.public_client.auth_method", "public client requires token_endpoint_auth_method=none")
		}
		if !a.requirePKCE {
			return platformdomain.Validation("require_pkce", "application.public_client.pkce_required", "public clients must require PKCE")
		}
	} else {
		if authMethod != AuthMethodBasic && authMethod != AuthMethodPost {
			return platformdomain.Validation("token_endpoint_auth_method", "application.confidential_client.auth_method", "confidential client requires client_secret_basic or client_secret_post")
		}
	}
	if err := ValidateGrantTypes(a.allowedGrantTypes); err != nil {
		return err
	}
	if clientType == ClientPublic && a.HasGrantType("client_credentials") {
		return platformdomain.Validation("allowed_grant_types", "application.public_client.grant_type", "public clients must not allow client_credentials")
	}
	if a.HasGrantType("refresh_token") && !a.HasGrantType("authorization_code") {
		return platformdomain.Validation("allowed_grant_types", "application.refresh_requires_auth_code", "refresh_token requires authorization_code")
	}
	if (a.HasGrantType("authorization_code") || a.HasGrantType("refresh_token")) && len(a.redirectURIs) == 0 {
		return platformdomain.Validation("redirect_uris", "application.redirect_uri.required", "redirect_uris must not be empty for authorization code or refresh token clients")
	}
	if err := ValidateRedirectURIs("redirect_uris", a.redirectURIs); err != nil {
		return err
	}
	if err := ValidateRedirectURIs("post_logout_redirect_uris", a.postLogoutRedirectURIs); err != nil {
		return err
	}
	if err := ValidateScopes(a.allowedScopes); err != nil {
		return err
	}
	if err := ValidateAuthMethods(a.allowedAuthMethods); err != nil {
		return err
	}
	return nil
}

func (a Application) AppID() string                       { return a.appID }
func (a Application) Slug() string                        { return a.slug }
func (a Application) Name() string                        { return a.name }
func (a Application) Status() Status                      { return a.status }
func (a Application) IsSystem() bool                      { return a.isSystem }
func (a Application) ClientType() ClientType              { return a.clientType }
func (a Application) TokenEndpointAuthMethod() AuthMethod { return a.tokenEndpointAuthMethod }
func (a Application) RequirePKCE() bool                   { return a.requirePKCE }
func (a Application) ClaimPolicy() ClaimPolicy            { return a.claimPolicy.Copy() }
func (a Application) Branding() Branding                  { return a.branding }
func (a Application) CreatedByUserID() string             { return a.createdByUserID }
func (a Application) CreatedAt() time.Time                { return a.createdAt }
func (a Application) UpdatedAt() time.Time                { return a.updatedAt }

func (a Application) AllowedGrantTypes() []string {
	return platformdomain.CloneSlice(a.allowedGrantTypes)
}

func (a Application) RedirectURIs() []string {
	return platformdomain.CloneSlice(a.redirectURIs)
}

func (a Application) PostLogoutRedirectURIs() []string {
	return platformdomain.CloneSlice(a.postLogoutRedirectURIs)
}

func (a Application) AllowedScopes() []string {
	return platformdomain.CloneSlice(a.allowedScopes)
}

func (a Application) AllowedAuthMethods() []string {
	return platformdomain.CloneSlice(a.allowedAuthMethods)
}

// Update 返回应用新状态；slug、状态、系统标记和创建信息不可通过此方法修改。
func (a Application) Update(input ApplicationUpdate) (Application, error) {
	updated := a
	updated.name = strings.TrimSpace(input.Name)
	updated.tokenEndpointAuthMethod = input.TokenEndpointAuthMethod
	updated.requirePKCE = input.RequirePKCE
	updated.allowedGrantTypes = normalizeStrings(input.AllowedGrantTypes)
	updated.redirectURIs = normalizeStrings(input.RedirectURIs)
	updated.postLogoutRedirectURIs = normalizeStrings(input.PostLogoutRedirectURIs)
	updated.allowedScopes = normalizeStrings(input.AllowedScopes)
	if len(input.AllowedAuthMethods) > 0 {
		updated.allowedAuthMethods = normalizeAuthMethods(input.AllowedAuthMethods)
	}
	updated.claimPolicy = input.ClaimPolicy.Copy()
	updated.branding = input.Branding
	updated.updatedAt = input.UpdatedAt
	if err := updated.validate(); err != nil {
		return Application{}, err
	}
	return updated.withEvent(ApplicationUpdated{applicationEventBase{
		data: newApplicationEventData(updated, input.UpdatedAt), occurredOn: input.UpdatedAt,
	}}), nil
}

// RecordCreated 记录应用创建事件。构造函数同时用于仓储重建，因此创建事件由创建用例显式记录。
func (a Application) RecordCreated(occurredOn time.Time) Application {
	if occurredOn.IsZero() {
		occurredOn = a.updatedAt
	}
	return a.withEvent(ApplicationCreated{applicationEventBase{
		data: newApplicationEventData(a, occurredOn), occurredOn: occurredOn,
	}})
}

// Events 返回聚合已记录的领域事件副本。
func (a Application) Events() []event.Event {
	return platformdomain.CloneSlice(a.events)
}

// ClearEvents 返回清空事件后的聚合副本。
func (a Application) ClearEvents() Application {
	a.events = nil
	return a
}

func (a Application) withEvent(domainEvent event.Event) Application {
	events := make([]event.Event, len(a.events), len(a.events)+1)
	copy(events, a.events)
	a.events = append(events, domainEvent)
	return a
}

func (a Application) Disable(now time.Time) (Application, error) {
	if a.isSystem {
		return Application{}, ErrForbidden
	}
	if now.IsZero() {
		return Application{}, platformdomain.Validation("updated_at", "application.timestamp.required", "updated_at is required")
	}
	a.status = StatusDisabled
	a.updatedAt = now
	return a.withEvent(ApplicationDisabled{applicationEventBase{
		data: newApplicationEventData(a, now), occurredOn: now,
	}}), nil
}

func (a Application) Enable(now time.Time) (Application, error) {
	if a.isSystem {
		return Application{}, ErrForbidden
	}
	if now.IsZero() {
		return Application{}, platformdomain.Validation("updated_at", "application.timestamp.required", "updated_at is required")
	}
	a.status = StatusActive
	a.updatedAt = now
	return a.withEvent(ApplicationEnabled{applicationEventBase{
		data: newApplicationEventData(a, now), occurredOn: now,
	}}), nil
}

func (a Application) HasRedirectURI(uri string) bool {
	for _, item := range a.redirectURIs {
		if item == uri {
			return true
		}
	}
	return false
}

func (a Application) HasPostLogoutRedirectURI(uri string) bool {
	for _, item := range a.postLogoutRedirectURIs {
		if item == uri {
			return true
		}
	}
	return false
}

func (a Application) HasScope(scope string) bool {
	for _, item := range a.allowedScopes {
		if item == scope {
			return true
		}
	}
	return false
}

func (a Application) HasGrantType(grant string) bool {
	for _, item := range a.allowedGrantTypes {
		if item == grant {
			return true
		}
	}
	return false
}

type AppSecret struct {
	ID              string
	AppID           string
	SecretPrefix    string
	SecretHash      string
	Status          SecretStatus
	CreatedAt       time.Time
	ExpiresAt       *time.Time
	RetiredAt       *time.Time
	CreatedByUserID string
}

type SecretStatus string

const (
	SecretActive  SecretStatus = "active"
	SecretRetired SecretStatus = "retired"
	SecretRevoked SecretStatus = "revoked"
)

type Repository interface {
	Create(ctx context.Context, app Application) error
	Update(ctx context.Context, app Application) error
	FindByID(ctx context.Context, appID string) (Application, error)
	FindBySlug(ctx context.Context, slug string) (Application, error)
	List(ctx context.Context, status Status, limit, offset int) ([]Application, error)
	Count(ctx context.Context, status Status) (int64, error)
}

type SecretRepository interface {
	Create(ctx context.Context, secret AppSecret) error
	FindActiveByAppID(ctx context.Context, appID string) ([]AppSecret, error)
	ListByAppID(ctx context.Context, appID string) ([]AppSecret, error)
	FindByID(ctx context.Context, appID, secretID string) (AppSecret, error)
	Retire(ctx context.Context, appID, secretID string, now time.Time) error
	Revoke(ctx context.Context, appID, secretID string, now time.Time) error
}
