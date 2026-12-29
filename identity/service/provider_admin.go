// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: identity/service 认证 provider 管理服务
// +----------------------------------------------------------------------
package service

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	auditdomain "github.com/darkerjoe/lioniam/audit/domain"
	"github.com/darkerjoe/lioniam/identity/authn"
	"github.com/darkerjoe/lioniam/identity/domain"
	"github.com/darkerjoe/lioniam/platform/clock"
	"github.com/darkerjoe/lioniam/platform/ids"
	"github.com/google/uuid"
)

type AuthProviderOptions struct {
	Providers domain.AuthProviderRepository
	Registry  *authn.Registry
	Audit     AuditWriter
	Clock     clock.Clock
}

type AuthProviderService struct {
	opts AuthProviderOptions
}

type AuthProviderCreateInput struct {
	Key           string
	Method        string
	Driver        string
	Channel       string
	ApplicationID string
	IdentitySpace string
	Config        json.RawMessage
	SecretRefs    map[string]string
	Enabled       *bool
}

type AuthProviderUpdateInput struct {
	Key           *string
	Method        *string
	Driver        *string
	Channel       *string
	ApplicationID *string
	IdentitySpace *string
	Config        json.RawMessage
	SecretRefs    map[string]string
	Enabled       *bool
}

func NewAuthProviderService(opts AuthProviderOptions) (*AuthProviderService, error) {
	if opts.Providers == nil {
		return nil, fmt.Errorf("identity provider service: repository is required")
	}
	if opts.Clock == nil {
		opts.Clock = clock.System{}
	}
	return &AuthProviderService{opts: opts}, nil
}

func (s *AuthProviderService) List(ctx context.Context, applicationID, method string) ([]domain.AuthProvider, error) {
	return s.opts.Providers.List(ctx, strings.TrimSpace(applicationID), strings.TrimSpace(method))
}

func (s *AuthProviderService) Get(ctx context.Context, providerID string) (domain.AuthProvider, error) {
	provider, err := s.opts.Providers.FindByID(ctx, strings.TrimSpace(providerID))
	if err != nil {
		if err == domain.ErrNotFound {
			return domain.AuthProvider{}, domain.ErrNotFound
		}
		return domain.AuthProvider{}, domain.ErrInternal(err)
	}
	return provider, nil
}

func (s *AuthProviderService) Create(ctx context.Context, input AuthProviderCreateInput, actorUserID string) (domain.AuthProvider, error) {
	now := s.now()
	provider := domain.AuthProvider{
		ID: "", Key: strings.TrimSpace(input.Key), Method: strings.TrimSpace(input.Method),
		Driver: strings.TrimSpace(input.Driver), Channel: strings.TrimSpace(input.Channel),
		ApplicationID: strings.TrimSpace(input.ApplicationID), IdentitySpace: strings.TrimSpace(input.IdentitySpace),
		Config: input.Config, SecretRefs: marshalSecretRefs(input.SecretRefs),
		Enabled: true, CreatedAt: now, UpdatedAt: now,
	}
	if input.Enabled != nil {
		provider.Enabled = *input.Enabled
	}
	if err := s.validate(&provider); err != nil {
		return domain.AuthProvider{}, err
	}
	id, err := ids.New()
	if err != nil {
		return domain.AuthProvider{}, domain.ErrInternal(err)
	}
	provider.ID = id
	if err := s.opts.Providers.Create(ctx, provider); err != nil {
		if err == domain.ErrAuthnConflict {
			return domain.AuthProvider{}, domain.ErrAuthnConflict
		}
		return domain.AuthProvider{}, domain.ErrInternal(err)
	}
	_ = s.audit(ctx, actorUserID, "auth_provider.created", provider.ID)
	return provider, nil
}

func (s *AuthProviderService) Update(ctx context.Context, providerID string, input AuthProviderUpdateInput, actorUserID string) (domain.AuthProvider, error) {
	current, err := s.opts.Providers.FindByID(ctx, providerID)
	if err != nil {
		if err == domain.ErrNotFound {
			return domain.AuthProvider{}, domain.ErrNotFound
		}
		return domain.AuthProvider{}, domain.ErrInternal(err)
	}
	if input.Key != nil {
		current.Key = strings.TrimSpace(*input.Key)
	}
	if input.Method != nil {
		current.Method = strings.TrimSpace(*input.Method)
	}
	if input.Driver != nil {
		current.Driver = strings.TrimSpace(*input.Driver)
	}
	if input.Channel != nil {
		current.Channel = strings.TrimSpace(*input.Channel)
	}
	if input.ApplicationID != nil {
		current.ApplicationID = strings.TrimSpace(*input.ApplicationID)
	}
	if input.IdentitySpace != nil {
		current.IdentitySpace = strings.TrimSpace(*input.IdentitySpace)
	}
	if len(input.Config) > 0 {
		current.Config = input.Config
	}
	if input.SecretRefs != nil {
		current.SecretRefs = marshalSecretRefs(input.SecretRefs)
	}
	if input.Enabled != nil {
		current.Enabled = *input.Enabled
	}
	current.UpdatedAt = s.now()
	if err := s.validate(&current); err != nil {
		return domain.AuthProvider{}, err
	}
	if err := s.opts.Providers.Update(ctx, current); err != nil {
		if err == domain.ErrAuthnConflict {
			return domain.AuthProvider{}, domain.ErrAuthnConflict
		}
		return domain.AuthProvider{}, domain.ErrInternal(err)
	}
	_ = s.audit(ctx, actorUserID, "auth_provider.updated", current.ID)
	return current, nil
}

func (s *AuthProviderService) validate(provider *domain.AuthProvider) error {
	if provider.Key == "" || strings.ContainsAny(provider.Key, " \t\r\n") {
		return domain.ErrBadRequest("provider key is required")
	}
	if provider.Method == "" {
		return domain.ErrBadRequest("provider method is required")
	}
	if provider.Driver == "" {
		return domain.ErrBadRequest("provider driver is required")
	}
	if s.opts.Registry != nil {
		if _, ok := s.opts.Registry.Get(provider.Driver); !ok {
			return domain.ErrBadRequest("provider driver is not registered")
		}
	}
	if provider.ApplicationID != "" {
		if _, err := uuid.Parse(provider.ApplicationID); err != nil {
			return domain.ErrBadRequest("application_id must be a UUID")
		}
	}
	config := strings.TrimSpace(string(provider.Config))
	if config == "" {
		provider.Config = []byte(`{}`)
	} else if !json.Valid(provider.Config) {
		return domain.ErrBadRequest("provider config must be valid JSON")
	}
	if strings.TrimSpace(string(provider.SecretRefs)) == "" || string(provider.SecretRefs) == "null" {
		provider.SecretRefs = []byte(`{}`)
	}
	return nil
}

func marshalSecretRefs(values map[string]string) []byte {
	if len(values) == 0 {
		return []byte(`{}`)
	}
	normalized := make(map[string]string, len(values))
	for key, value := range values {
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		if key != "" && value != "" {
			normalized[key] = value
		}
	}
	encoded, err := json.Marshal(normalized)
	if err != nil {
		return []byte(`{}`)
	}
	return encoded
}

func (s *AuthProviderService) audit(ctx context.Context, actorUserID, action, providerID string) error {
	if s.opts.Audit == nil {
		return nil
	}
	return s.opts.Audit.Record(ctx, auditdomain.AuditEvent{
		ActorType: "user", ActorID: actorUserID, Action: action,
		TargetType: "auth_provider", TargetID: providerID, Result: "success",
	})
}

func (s *AuthProviderService) now() time.Time {
	if s.opts.Clock == nil {
		return time.Now().UTC()
	}
	return s.opts.Clock.Now()
}
