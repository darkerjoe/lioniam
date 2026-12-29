// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: identity/service provider 解析与认证方式策略
// +----------------------------------------------------------------------
package service

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/darkerjoe/lioniam/identity/authn"
	"github.com/darkerjoe/lioniam/identity/domain"
)

func (s *AuthenticationService) methodAllowed(ctx context.Context, applicationID, method string) error {
	if s.opts.Methods == nil || strings.TrimSpace(applicationID) == "" {
		return nil
	}
	allowed, err := s.opts.Methods.AllowedAuthMethods(ctx, applicationID)
	if err != nil {
		return domain.ErrInternal(err)
	}
	for _, item := range allowed {
		if strings.TrimSpace(item) == method {
			return nil
		}
	}
	return domain.ErrForbidden("authentication method is not enabled for this application")
}

func (s *AuthenticationService) resolveProvider(
	ctx context.Context,
	applicationID, method, providerKey string,
) (domain.AuthProvider, authn.Provider, authn.Driver, error) {
	var provider domain.AuthProvider
	var err error
	if key := strings.TrimSpace(providerKey); key != "" {
		provider, err = s.opts.Providers.FindByKey(ctx, key)
	} else {
		var providers []domain.AuthProvider
		providers, err = s.opts.Providers.ListEnabled(ctx, applicationID, method)
		if err == nil {
			if len(providers) == 0 {
				err = domain.ErrNotFound
			} else {
				provider = providers[0]
			}
		}
	}
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return domain.AuthProvider{}, authn.Provider{}, nil, domain.ErrUnavailable("authentication provider is unavailable")
		}
		return domain.AuthProvider{}, authn.Provider{}, nil, domain.ErrInternal(err)
	}
	if !provider.Enabled {
		return domain.AuthProvider{}, authn.Provider{}, nil, domain.ErrUnavailable("authentication provider is disabled")
	}
	if provider.Method != method {
		return domain.AuthProvider{}, authn.Provider{}, nil, domain.ErrUnavailable("authentication provider method mismatch")
	}
	if provider.ApplicationID != "" && provider.ApplicationID != applicationID {
		return domain.AuthProvider{}, authn.Provider{}, nil, domain.ErrForbidden("authentication provider is not enabled for this application")
	}
	if err := s.methodAllowed(ctx, applicationID, method); err != nil {
		return domain.AuthProvider{}, authn.Provider{}, nil, err
	}
	driver, ok := s.opts.Registry.Get(provider.Driver)
	if !ok {
		return domain.AuthProvider{}, authn.Provider{}, nil, domain.ErrUnavailable("authentication driver is unavailable")
	}
	secrets := map[string]string{}
	if s.opts.Secrets != nil {
		secrets, err = s.opts.Secrets.Resolve(ctx, provider.SecretRefs)
		if err != nil {
			return domain.AuthProvider{}, authn.Provider{}, nil, domain.ErrInternal(fmt.Errorf("resolve provider secrets: %w", err))
		}
	}
	configured := authn.Provider{
		ID: provider.ID, Key: provider.Key, Method: provider.Method, Driver: provider.Driver,
		Channel: provider.Channel, ApplicationID: provider.ApplicationID,
		IdentitySpace: provider.IdentitySpace, Config: append([]byte(nil), provider.Config...),
		Secrets: secrets, Enabled: provider.Enabled,
	}
	if err := driver.ValidateConfig(configured); err != nil {
		return domain.AuthProvider{}, authn.Provider{}, nil, domain.ErrUnavailable("authentication provider configuration is invalid")
	}
	return provider, configured, driver, nil
}
