// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: 应用登记、客户端认证与 app_secret 用例（M3）
// +----------------------------------------------------------------------
package service

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/darkerjoe/lioniam/application/domain"
	auditdomain "github.com/darkerjoe/lioniam/audit/domain"
	"github.com/darkerjoe/lioniam/platform/clock"
	"github.com/darkerjoe/lioniam/platform/crypto"
	"github.com/darkerjoe/lioniam/platform/ids"
	"github.com/google/uuid"
)

type TxManager interface {
	WithTx(ctx context.Context, fn func(context.Context) error) error
}

type AuditWriter interface {
	Record(ctx context.Context, event auditdomain.AuditEvent) error
}

type ReviewerAuthorizer interface {
	IsPlatformAdmin(ctx context.Context, userID string) (bool, error)
}

type Options struct {
	Apps         domain.Repository
	Secrets      domain.SecretRepository
	Requests     domain.RequestRepository
	Catalog      domain.CatalogRepository
	Tx           TxManager
	Clock        clock.Clock
	SecretPepper string
	Audit        AuditWriter
	Reviewers    ReviewerAuthorizer
}

type Service struct {
	opts Options
}

func New(opts Options) (*Service, error) {
	if opts.Apps == nil {
		return nil, fmt.Errorf("application service: application repository is required")
	}
	if opts.Requests == nil || opts.Catalog == nil {
		return nil, fmt.Errorf("application service: request and catalog repositories are required")
	}
	if opts.Clock == nil {
		opts.Clock = clock.System{}
	}
	if opts.Tx == nil {
		return nil, fmt.Errorf("application service: transaction manager is required")
	}
	return &Service{opts: opts}, nil
}

type CreateInput struct {
	Name                    string
	Slug                    string
	ClientType              domain.ClientType
	TokenEndpointAuthMethod domain.AuthMethod
	RequirePKCE             *bool
	AllowedGrantTypes       []string
	RedirectURIs            []string
	PostLogoutRedirectURIs  []string
	AllowedScopes           []string
	ClaimPolicy             []byte
	Branding                []byte
	CreatedByUserID         string
}

// Create 登记一个 OAuth 客户端；机密客户端返回一次性明文 secret。
func (s *Service) Create(ctx context.Context, input CreateInput) (domain.Application, string, error) {
	name := strings.TrimSpace(input.Name)
	slug := strings.ToLower(strings.TrimSpace(input.Slug))
	if name == "" || utf8.RuneCountInString(name) > 100 {
		return domain.Application{}, "", fmt.Errorf("application name must be 1-100 characters")
	}
	if slug == "" || len(slug) > 64 {
		return domain.Application{}, "", fmt.Errorf("application slug must be 1-64 characters")
	}
	switch input.ClientType {
	case domain.ClientConfidential, domain.ClientPublic:
	default:
		return domain.Application{}, "", fmt.Errorf("invalid client type")
	}
	if input.ClientType == domain.ClientPublic {
		if input.TokenEndpointAuthMethod == "" {
			input.TokenEndpointAuthMethod = domain.AuthMethodNone
		}
		if input.TokenEndpointAuthMethod != domain.AuthMethodNone {
			return domain.Application{}, "", fmt.Errorf("public client requires token_endpoint_auth_method=none")
		}
	} else {
		if input.TokenEndpointAuthMethod != domain.AuthMethodBasic && input.TokenEndpointAuthMethod != domain.AuthMethodPost {
			return domain.Application{}, "", fmt.Errorf("confidential client requires client_secret_basic or client_secret_post")
		}
	}
	if err := validateRedirectURIs(input.RedirectURIs); err != nil {
		return domain.Application{}, "", err
	}
	if err := validateRedirectURIs(input.PostLogoutRedirectURIs); err != nil {
		return domain.Application{}, "", err
	}
	if err := validateGrantTypes(input.AllowedGrantTypes); err != nil {
		return domain.Application{}, "", err
	}
	requirePKCE := true
	if input.RequirePKCE != nil {
		requirePKCE = *input.RequirePKCE
	}
	branding := input.Branding
	if len(branding) == 0 {
		branding = []byte(`{}`)
	}
	if !json.Valid(branding) {
		return domain.Application{}, "", fmt.Errorf("branding must be valid JSON")
	}
	claimPolicy := input.ClaimPolicy
	if len(strings.TrimSpace(string(claimPolicy))) == 0 {
		claimPolicy = []byte(domain.DefaultClaimPolicyJSON)
	}
	if _, err := domain.ParseClaimPolicy(claimPolicy); err != nil {
		return domain.Application{}, "", err
	}
	input.AllowedGrantTypes = nonNilStrings(input.AllowedGrantTypes)
	input.RedirectURIs = nonNilStrings(input.RedirectURIs)
	input.PostLogoutRedirectURIs = nonNilStrings(input.PostLogoutRedirectURIs)
	input.AllowedScopes = nonNilStrings(input.AllowedScopes)
	now := s.opts.Clock.Now().UTC()
	appID, err := ids.New()
	if err != nil {
		return domain.Application{}, "", err
	}
	app := domain.Application{
		AppID: appID, Slug: slug, Name: name, Status: domain.StatusActive,
		ClientType: input.ClientType, TokenEndpointAuthMethod: input.TokenEndpointAuthMethod,
		RequirePKCE:       requirePKCE,
		AllowedGrantTypes: input.AllowedGrantTypes, RedirectURIs: input.RedirectURIs,
		PostLogoutRedirectURIs: input.PostLogoutRedirectURIs, AllowedScopes: input.AllowedScopes,
		ClaimPolicy: claimPolicy, Branding: branding, CreatedByUserID: input.CreatedByUserID, CreatedAt: now, UpdatedAt: now,
	}
	var rawSecret string
	if input.ClientType == domain.ClientConfidential {
		secret, prefix, err := crypto.GenerateAppSecret()
		if err != nil {
			return domain.Application{}, "", err
		}
		rawSecret = secret
		secretID, err := ids.New()
		if err != nil {
			return domain.Application{}, "", err
		}
		secretRecord := domain.AppSecret{
			ID: secretID, AppID: appID, SecretPrefix: prefix,
			SecretHash: crypto.HashAppSecret(secret, s.opts.SecretPepper),
			Status:     domain.SecretActive, CreatedAt: now, CreatedByUserID: input.CreatedByUserID,
		}
		if err := s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
			if err := s.opts.Apps.Create(txCtx, app); err != nil {
				return err
			}
			if s.opts.Secrets == nil {
				return fmt.Errorf("application service: secret repository is required")
			}
			if err := s.opts.Secrets.Create(txCtx, secretRecord); err != nil {
				return err
			}
			metadata, err := json.Marshal(map[string]any{"slug": app.Slug, "client_type": string(app.ClientType)})
			if err != nil {
				return err
			}
			return s.recordAudit(txCtx, auditdomain.AuditEvent{
				AppID: app.AppID, ActorType: actorType(input.CreatedByUserID), ActorID: input.CreatedByUserID,
				Action: "application.created", TargetType: "application", TargetID: app.AppID,
				Result: "success", Metadata: metadata,
			})
		}); err != nil {
			return domain.Application{}, "", err
		}
		return app, rawSecret, nil
	}
	if err := s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
		if err := s.opts.Apps.Create(txCtx, app); err != nil {
			return err
		}
		metadata, err := json.Marshal(map[string]any{"slug": app.Slug, "client_type": string(app.ClientType)})
		if err != nil {
			return err
		}
		return s.recordAudit(txCtx, auditdomain.AuditEvent{
			AppID: app.AppID, ActorType: actorType(input.CreatedByUserID), ActorID: input.CreatedByUserID,
			Action: "application.created", TargetType: "application", TargetID: app.AppID,
			Result: "success", Metadata: metadata,
		})
	}); err != nil {
		return domain.Application{}, "", err
	}
	return app, "", nil
}

type UpdateClientInput struct {
	AppID                   string
	Name                    string
	TokenEndpointAuthMethod domain.AuthMethod
	RequirePKCE             *bool
	AllowedGrantTypes       []string
	RedirectURIs            []string
	PostLogoutRedirectURIs  []string
	AllowedScopes           []string
	ClaimPolicy             []byte
	Branding                []byte
	ActorUserID             string
}

// UpdateClient 更新非凭据配置；客户端类型、认证方式与 secret 不在此处变更。
func (s *Service) UpdateClient(ctx context.Context, input UpdateClientInput) (domain.Application, error) {
	app, err := s.FindByID(ctx, input.AppID)
	if err != nil {
		return domain.Application{}, err
	}
	name := strings.TrimSpace(input.Name)
	if name == "" || utf8.RuneCountInString(name) > 100 {
		return domain.Application{}, fmt.Errorf("application name must be 1-100 characters")
	}
	if err := validateRedirectURIs(input.RedirectURIs); err != nil {
		return domain.Application{}, err
	}
	if err := validateRedirectURIs(input.PostLogoutRedirectURIs); err != nil {
		return domain.Application{}, err
	}
	if err := validateGrantTypes(input.AllowedGrantTypes); err != nil {
		return domain.Application{}, err
	}
	if input.TokenEndpointAuthMethod != "" {
		if app.ClientType == domain.ClientPublic && input.TokenEndpointAuthMethod != domain.AuthMethodNone {
			return domain.Application{}, fmt.Errorf("public client requires token_endpoint_auth_method=none")
		}
		if app.ClientType == domain.ClientConfidential &&
			input.TokenEndpointAuthMethod != domain.AuthMethodBasic && input.TokenEndpointAuthMethod != domain.AuthMethodPost {
			return domain.Application{}, fmt.Errorf("confidential client requires client_secret_basic or client_secret_post")
		}
		app.TokenEndpointAuthMethod = input.TokenEndpointAuthMethod
	}
	branding := input.Branding
	if len(branding) == 0 {
		branding = []byte(`{}`)
	}
	if !json.Valid(branding) {
		return domain.Application{}, fmt.Errorf("branding must be valid JSON")
	}
	if len(input.ClaimPolicy) > 0 {
		if _, err := domain.ParseClaimPolicy(input.ClaimPolicy); err != nil {
			return domain.Application{}, err
		}
		app.ClaimPolicy = input.ClaimPolicy
	}
	app.Name = name
	if input.RequirePKCE != nil {
		app.RequirePKCE = *input.RequirePKCE
	}
	app.AllowedGrantTypes = nonNilStrings(input.AllowedGrantTypes)
	app.RedirectURIs = nonNilStrings(input.RedirectURIs)
	app.PostLogoutRedirectURIs = nonNilStrings(input.PostLogoutRedirectURIs)
	app.AllowedScopes = nonNilStrings(input.AllowedScopes)
	app.Branding = branding
	app.UpdatedAt = s.opts.Clock.Now().UTC()
	if err := s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
		if err := s.opts.Apps.Update(txCtx, app); err != nil {
			return err
		}
		metadata, err := json.Marshal(map[string]any{"slug": app.Slug})
		if err != nil {
			return err
		}
		return s.recordAudit(txCtx, auditdomain.AuditEvent{
			AppID: app.AppID, ActorType: actorType(input.ActorUserID), ActorID: input.ActorUserID,
			Action: "application.updated", TargetType: "application", TargetID: app.AppID,
			Result: "success", Metadata: metadata,
		})
	}); err != nil {
		return domain.Application{}, err
	}
	return app, nil
}

func (s *Service) FindByID(ctx context.Context, appID string) (domain.Application, error) {
	if _, err := uuid.Parse(appID); err != nil {
		return domain.Application{}, domain.ErrNotFound
	}
	return s.opts.Apps.FindByID(ctx, appID)
}

func (s *Service) FindBySlug(ctx context.Context, slug string) (domain.Application, error) {
	return s.opts.Apps.FindBySlug(ctx, slug)
}

func (s *Service) ListApplications(ctx context.Context, status string, limit, offset int) ([]domain.Application, int64, error) {
	queryStatus := domain.Status(strings.TrimSpace(status))
	if queryStatus != "" && queryStatus != domain.StatusActive && queryStatus != domain.StatusDisabled {
		return nil, 0, fmt.Errorf("invalid application status %q", status)
	}
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}
	if s.opts.Apps == nil {
		return nil, 0, fmt.Errorf("application service: application repository is required")
	}
	apps, err := s.opts.Apps.List(ctx, queryStatus, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	total, err := s.opts.Apps.Count(ctx, queryStatus)
	if err != nil {
		return nil, 0, err
	}
	return apps, total, nil
}

func (s *Service) SetApplicationStatus(ctx context.Context, appID string, status domain.Status, actorUserID string) (domain.Application, error) {
	if status != domain.StatusActive && status != domain.StatusDisabled {
		return domain.Application{}, fmt.Errorf("invalid application status")
	}
	app, err := s.FindByID(ctx, appID)
	if err != nil {
		return domain.Application{}, err
	}
	if app.IsSystem {
		return domain.Application{}, domain.ErrForbidden
	}
	app.Status = status
	app.UpdatedAt = s.now()
	if err := s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
		if err := s.opts.Apps.Update(txCtx, app); err != nil {
			return err
		}
		action := "application.enabled"
		if status == domain.StatusDisabled {
			action = "application.disabled"
		}
		metadata, err := json.Marshal(map[string]any{"slug": app.Slug, "status": status})
		if err != nil {
			return err
		}
		return s.recordAudit(txCtx, auditdomain.AuditEvent{
			AppID: app.AppID, ActorType: actorType(actorUserID), ActorID: actorUserID,
			Action: action, TargetType: "application", TargetID: app.AppID,
			Result: "success", Metadata: metadata,
		})
	}); err != nil {
		return domain.Application{}, err
	}
	return app, nil
}

func (s *Service) FindPermission(ctx context.Context, permissionKey string) (domain.Permission, error) {
	return s.opts.Catalog.FindPermission(ctx, permissionKey)
}

func (s *Service) FindResourceType(ctx context.Context, appID, key string) (domain.ResourceType, error) {
	if _, err := uuid.Parse(appID); err != nil {
		return domain.ResourceType{}, domain.ErrNotFound
	}
	return s.opts.Catalog.FindResourceType(ctx, appID, key)
}

func (s *Service) ListResourceTypes(ctx context.Context, appID string) ([]domain.ResourceType, error) {
	return s.opts.Catalog.ListResourceTypes(ctx, appID)
}

func (s *Service) ListPermissions(ctx context.Context, appID string) ([]domain.Permission, error) {
	return s.opts.Catalog.ListPermissions(ctx, appID)
}

func (s *Service) FindPermissionsByIDs(ctx context.Context, ids []string) ([]domain.Permission, error) {
	return s.opts.Catalog.FindPermissionsByIDs(ctx, ids)
}

// AuthenticateClient 校验客户端身份；method 为 client_secret_basic / client_secret_post / none。
func (s *Service) AuthenticateClient(ctx context.Context, clientID, clientSecret, method string) (domain.Application, error) {
	app, err := s.opts.Apps.FindByID(ctx, clientID)
	if err != nil {
		if err == domain.ErrNotFound {
			return domain.Application{}, domain.ErrInvalidClient
		}
		return domain.Application{}, err
	}
	if app.Status != domain.StatusActive || app.IsSystem || app.ClientType == "" {
		return domain.Application{}, domain.ErrInvalidClient
	}
	if app.ClientType == domain.ClientPublic {
		if method != string(domain.AuthMethodNone) || clientSecret != "" {
			return domain.Application{}, domain.ErrInvalidClient
		}
		return app, nil
	}
	if app.ClientType != domain.ClientConfidential || clientSecret == "" || method != string(app.TokenEndpointAuthMethod) {
		return domain.Application{}, domain.ErrInvalidClient
	}
	if s.opts.Secrets == nil {
		return domain.Application{}, fmt.Errorf("application service: secret repository is required")
	}
	secrets, err := s.opts.Secrets.FindActiveByAppID(ctx, app.AppID)
	if err != nil {
		return domain.Application{}, err
	}
	for _, secret := range secrets {
		if crypto.VerifyAppSecret(clientSecret, secret.SecretHash, s.opts.SecretPepper) {
			return app, nil
		}
	}
	return domain.Application{}, domain.ErrInvalidClient
}

func nonNilStrings(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
}

func validateGrantTypes(values []string) error {
	for _, value := range values {
		switch value {
		case "authorization_code", "refresh_token", "client_credentials":
		default:
			return fmt.Errorf("unsupported grant type %q", value)
		}
	}
	return nil
}

func validateRedirectURIs(values []string) error {
	for _, value := range values {
		if value == "" {
			return fmt.Errorf("redirect URI must not be empty")
		}
		parsed, err := url.ParseRequestURI(value)
		if err != nil || parsed.Scheme == "" || parsed.Host == "" || parsed.Fragment != "" {
			return fmt.Errorf("invalid redirect URI %q", value)
		}
		if parsed.Scheme != "https" && parsed.Scheme != "http" {
			return fmt.Errorf("redirect URI must use http or https: %q", value)
		}
	}
	return nil
}

func (s *Service) now() time.Time {
	return s.opts.Clock.Now().UTC()
}
