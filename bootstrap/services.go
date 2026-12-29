// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: 用例服务装配（身份、租户、邀请）
// +----------------------------------------------------------------------
package bootstrap

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	ddservice "github.com/darkerjoe/liongo/ddd/application/service"
	applicationinfra "github.com/darkerjoe/lioniam/application/infra"
	applicationservice "github.com/darkerjoe/lioniam/application/service"
	auditinfra "github.com/darkerjoe/lioniam/audit/infra"
	auditservice "github.com/darkerjoe/lioniam/audit/service"
	authzinfra "github.com/darkerjoe/lioniam/authz/infra"
	authzservice "github.com/darkerjoe/lioniam/authz/service"
	identityauthn "github.com/darkerjoe/lioniam/identity/authn"
	identitydomain "github.com/darkerjoe/lioniam/identity/domain"
	identityinfra "github.com/darkerjoe/lioniam/identity/infra"
	passworddriver "github.com/darkerjoe/lioniam/identity/infra/authn/password"
	smsdriver "github.com/darkerjoe/lioniam/identity/infra/authn/sms"
	wechatdriver "github.com/darkerjoe/lioniam/identity/infra/authn/wechat"
	identityservice "github.com/darkerjoe/lioniam/identity/service"
	oauthinfra "github.com/darkerjoe/lioniam/oauth/infra"
	oauthservice "github.com/darkerjoe/lioniam/oauth/service"
	"github.com/darkerjoe/lioniam/platform/clock"
	"github.com/darkerjoe/lioniam/platform/config"
	"github.com/darkerjoe/lioniam/platform/crypto"
	"github.com/darkerjoe/lioniam/platform/database"
	"github.com/darkerjoe/lioniam/platform/security"
	tenancydomain "github.com/darkerjoe/lioniam/tenancy/domain"
	tenancyinfra "github.com/darkerjoe/lioniam/tenancy/infra"
	tenancyservice "github.com/darkerjoe/lioniam/tenancy/service"
	"github.com/jackc/pgx/v5/pgxpool"
)

// newServiceRegistry 创建 DDD Registry；当前阶段业务用例由 service 层直接装配。
func newServiceRegistry() *ddservice.Registry {
	return ddservice.NewRegistry()
}

func newRoleQuery(pool *pgxpool.Pool) (*authzservice.RoleQuery, error) {
	if pool == nil {
		return nil, nil
	}
	return authzservice.NewRoleQuery(authzinfra.NewRoleDAO(authzinfra.NewRoleStore(pool)))
}

func newPlatformAdminQuery(pool *pgxpool.Pool) (*authzservice.PlatformAdminQuery, error) {
	if pool == nil {
		return nil, nil
	}
	return authzservice.NewPlatformAdminQuery(authzinfra.NewPlatformAdminDAO(authzinfra.NewPlatformAdminStore(pool)))
}

func newRoleBindingQuery(pool *pgxpool.Pool) (*authzservice.RoleBindingQuery, error) {
	if pool == nil {
		return nil, nil
	}
	return authzservice.NewRoleBindingQuery(authzinfra.NewRoleBindingDAO(authzinfra.NewRoleStore(pool)))
}

func newGrantQuery(pool *pgxpool.Pool) (*authzservice.GrantQuery, error) {
	if pool == nil {
		return nil, nil
	}
	return authzservice.NewGrantQuery(authzinfra.NewGrantDAO(authzinfra.NewAccessStore(pool)))
}

func newApplicationQuery(pool *pgxpool.Pool) (*applicationservice.ApplicationQuery, error) {
	if pool == nil {
		return nil, nil
	}
	return applicationservice.NewApplicationQuery(applicationinfra.NewApplicationDAO(applicationinfra.NewApplicationStore(pool)))
}

func newHistoryStore(pool *pgxpool.Pool, cfg config.Config) *applicationinfra.EventHistoryStore {
	if cfg.HistoryReadsShadow() {
		return applicationinfra.NewEventHistoryStoreForTable(pool, applicationinfra.ShadowHistoryTable)
	}
	return applicationinfra.NewEventHistoryStore(pool)
}

func newApplicationEventQuery(pool *pgxpool.Pool, cfg config.Config) (*applicationservice.ApplicationEventQuery, error) {
	if pool == nil {
		return nil, nil
	}
	return applicationservice.NewApplicationEventQuery(applicationinfra.NewApplicationEventDAO(newHistoryStore(pool, cfg)))
}

func newApplicationRequestQuery(pool *pgxpool.Pool) (*applicationservice.ApplicationRequestQuery, error) {
	if pool == nil {
		return nil, nil
	}
	return applicationservice.NewApplicationRequestQuery(applicationinfra.NewApplicationRequestDAO(applicationinfra.NewRequestStore(pool)))
}

func newUserQuery(pool *pgxpool.Pool) (*identityservice.UserQuery, error) {
	if pool == nil {
		return nil, nil
	}
	return identityservice.NewUserQuery(identityinfra.NewUserDAO(identityinfra.NewUserStore(pool)))
}

func newRegistrationQuery(pool *pgxpool.Pool) (*identityservice.RegistrationQuery, error) {
	if pool == nil {
		return nil, nil
	}
	return identityservice.NewRegistrationQuery(identityinfra.NewRegistrationDAO(identityinfra.NewRegistrationStore(pool)))
}

func newAuthService(pool *pgxpool.Pool, cfg config.Config, tenancy *tenancyservice.Service, authz *authzservice.Service) (*identityservice.AuthService, error) {
	if pool == nil {
		return nil, nil
	}
	emailCipher, err := crypto.LoadEmailCipher(cfg.EmailPayloadKey, cfg.Env)
	if err != nil {
		return nil, err
	}
	return identityservice.New(identityservice.Options{
		EmailCipher:         emailCipher,
		Users:               identityinfra.NewUserStore(pool),
		Credentials:         identityinfra.NewCredentialStore(pool),
		Sessions:            identityinfra.NewSessionStore(pool),
		Tokens:              identityinfra.NewTokenStore(pool),
		Registrations:       identityinfra.NewRegistrationStore(pool),
		Tx:                  database.NewTxManager(pool),
		Outbox:              auditinfra.NewOutboxStore(pool),
		Audit:               auditinfra.NewAuditStore(pool),
		Invitations:         tenancy,
		Memberships:         tenancy,
		RefreshTokens:       oauthinfra.NewRefreshStore(pool),
		Roles:               authz,
		Throttle:            security.NewPGThrottle(pool),
		AuthUIBaseURL:       cfg.AuthUIBaseURL,
		SessionIdleTTL:      cfg.SessionIdleTTL,
		SessionAbsoluteTTL:  cfg.SessionAbsoluteTTL,
		LoginMaxFailures:    cfg.LoginMaxFailures,
		LoginWindow:         cfg.LoginWindow,
		RegisterMaxAttempts: cfg.RegisterMaxAttempts,
		RegisterWindow:      cfg.RegisterWindow,
		ResetMaxAttempts:    cfg.ResetMaxAttempts,
		ResetWindow:         cfg.ResetWindow,
	})
}

type envSecretResolver struct{}

func (envSecretResolver) Resolve(_ context.Context, refs []byte) (map[string]string, error) {
	result := map[string]string{}
	if len(refs) == 0 {
		return result, nil
	}
	var raw map[string]string
	if err := json.Unmarshal(refs, &raw); err != nil {
		return nil, fmt.Errorf("decode secret refs: %w", err)
	}
	for name, envKey := range raw {
		value := config.ReadSecret(envKey)
		if value == "" {
			return nil, fmt.Errorf("secret %q is not configured", name)
		}
		result[name] = value
	}
	return result, nil
}

type applicationAuthPolicy struct {
	apps *applicationservice.Service
}

func (p applicationAuthPolicy) AllowedAuthMethods(ctx context.Context, appID string) ([]string, error) {
	if p.apps == nil {
		return nil, errors.New("application service unavailable")
	}
	return p.apps.AllowedAuthMethods(ctx, appID)
}

func newAuthDriverRegistry() (*identityauthn.Registry, error) {
	registry := identityauthn.NewRegistry()
	if err := registry.Register(passworddriver.New()); err != nil {
		return nil, err
	}
	smsProvider, err := smsdriver.New(smsdriver.Unavailable())
	if err != nil {
		return nil, err
	}
	if err := registry.Register(smsProvider); err != nil {
		return nil, err
	}
	if err := registry.Register(wechatdriver.New(nil)); err != nil {
		return nil, err
	}
	return registry, nil
}

func newAuthProviderService(pool *pgxpool.Pool) (*identityservice.AuthProviderService, error) {
	if pool == nil {
		return nil, nil
	}
	registry, err := newAuthDriverRegistry()
	if err != nil {
		return nil, err
	}
	return identityservice.NewAuthProviderService(identityservice.AuthProviderOptions{
		Providers: identityinfra.NewAuthProviderStore(pool),
		Registry:  registry,
		Audit:     auditinfra.NewAuditStore(pool),
		Clock:     clock.System{},
	})
}

func newAuthenticationService(pool *pgxpool.Pool, cfg config.Config, apps *applicationservice.Service) (*identityservice.AuthenticationService, error) {
	if pool == nil {
		return nil, nil
	}
	registry, err := newAuthDriverRegistry()
	if err != nil {
		return nil, err
	}
	return identityservice.NewAuthentication(identityservice.AuthenticationOptions{
		Users:              identityinfra.NewUserStore(pool),
		Authenticators:     identityinfra.NewAuthenticatorStore(pool),
		Aliases:            identityinfra.NewIdentityAliasStore(pool),
		Challenges:         identityinfra.NewAuthChallengeStore(pool),
		Providers:          identityinfra.NewAuthProviderStore(pool),
		Sessions:           identityinfra.NewSessionStore(pool),
		Tx:                 database.NewTxManager(pool),
		Audit:              auditinfra.NewAuditStore(pool),
		Outbox:             auditinfra.NewOutboxStore(pool),
		Registry:           registry,
		Throttle:           security.NewPGThrottle(pool),
		Clock:              clock.System{},
		Secrets:            envSecretResolver{},
		Methods:            applicationAuthPolicy{apps: apps},
		SessionIdleTTL:     cfg.SessionIdleTTL,
		SessionAbsoluteTTL: cfg.SessionAbsoluteTTL,
	})
}

func newApplicationService(pool *pgxpool.Pool, cfg config.Config) (*applicationservice.Service, error) {
	if pool == nil {
		return nil, nil
	}
	return applicationservice.New(applicationservice.Options{
		Apps:         applicationinfra.NewApplicationStore(pool),
		Secrets:      applicationinfra.NewSecretStore(pool),
		Requests:     applicationinfra.NewRequestStore(pool),
		Catalog:      applicationinfra.NewCatalogStore(pool),
		Tx:           database.NewTxManager(pool),
		Clock:        clock.System{},
		SecretPepper: cfg.AppSecretPepper,
		Audit:        auditinfra.NewAuditStore(pool),
		Outbox:       auditinfra.NewOutboxStore(pool),
		History:      newHistoryStore(pool, cfg),
		Reviewers:    authzinfra.NewPlatformAdminStore(pool),
	})
}

func newOAuthService(pool *pgxpool.Pool, cfg config.Config, apps *applicationservice.Service,
	sessions oauthservice.SessionReader, keys crypto.KeyProvider, signer *crypto.JWTSigner) (*oauthservice.OAuthService, error) {
	if pool == nil {
		return nil, nil
	}
	return oauthservice.NewOAuthService(oauthservice.Options{
		Apps: apps, Sessions: sessions, Users: identityinfra.NewUserStore(pool),
		AuthorizeRequests: oauthinfra.NewAuthorizeStore(pool),
		Codes:             oauthinfra.NewCodeStore(pool),
		RefreshTokens:     oauthinfra.NewRefreshStore(pool),
		Tx:                database.NewTxManager(pool),
		Clock:             clock.System{},
		Signer:            signer,
		Keys:              keys,
		Issuer:            cfg.PublicURL,
		Audience:          cfg.APIAudience,
		AuthUIBaseURL:     cfg.AuthUIBaseURL,
		AuthCodeTTL:       cfg.AuthCodeTTL,
		AccessTokenTTL:    cfg.AccessTokenTTL,
		RefreshTokenTTL:   cfg.RefreshTokenTTL,
	})
}

func newOAuthFlowService(pool *pgxpool.Pool) (*oauthservice.FlowService, error) {
	if pool == nil {
		return nil, nil
	}
	return oauthservice.NewFlowService(oauthinfra.NewFlowStore(pool))
}

func newAuditQueryService(pool *pgxpool.Pool) (*auditservice.QueryService, error) {
	if pool == nil {
		return nil, nil
	}
	return auditservice.NewQueryService(auditinfra.NewAuditDAO(auditinfra.NewAuditStore(pool)))
}

func newAuthzService(pool *pgxpool.Pool) (*authzservice.Service, error) {
	if pool == nil {
		return nil, nil
	}
	return authzservice.NewWithOptions(authzservice.AccessOptions{
		Roles:          authzinfra.NewRoleStore(pool),
		Access:         authzinfra.NewAccessStore(pool),
		Users:          identityinfra.NewUserStore(pool),
		PlatformAdmins: authzinfra.NewPlatformAdminStore(pool),
		Catalog:        applicationinfra.NewCatalogStore(pool),
		Audit:          auditinfra.NewAuditStore(pool),
		Tx:             database.NewTxManager(pool),
		Clock:          clock.System{},
	})
}

func newInvitationQuery(pool *pgxpool.Pool) (*tenancyservice.InvitationQuery, error) {
	if pool == nil {
		return nil, nil
	}
	return tenancyservice.NewInvitationQuery(tenancyinfra.NewInvitationDAO(tenancyinfra.NewInvitationStore(pool)))
}

func newMemberQuery(pool *pgxpool.Pool) (*tenancyservice.MemberQuery, error) {
	if pool == nil {
		return nil, nil
	}
	return tenancyservice.NewMemberQuery(
		tenancyinfra.NewMemberDAO(tenancyinfra.NewMembershipStore(pool)),
		tenancyinfra.NewTenantStore(pool),
	)
}

func newTenantQuery(pool *pgxpool.Pool) (*tenancyservice.TenantQuery, error) {
	if pool == nil {
		return nil, nil
	}
	return tenancyservice.NewTenantQuery(tenancyinfra.NewTenantDAO(tenancyinfra.NewTenantStore(pool)))
}

func newTenancyService(pool *pgxpool.Pool, cfg config.Config, roles tenancyservice.RoleService) (*tenancyservice.Service, error) {
	if pool == nil {
		return nil, nil
	}
	emailCipher, err := crypto.LoadEmailCipher(cfg.EmailPayloadKey, cfg.Env)
	if err != nil {
		return nil, err
	}
	return tenancyservice.New(tenancyservice.Options{
		EmailCipher:           emailCipher,
		Tenants:               tenancyinfra.NewTenantStore(pool),
		Memberships:           tenancyinfra.NewMembershipStore(pool),
		Invitations:           tenancyinfra.NewInvitationStore(pool),
		Users:                 &userDirectory{users: identityinfra.NewUserStore(pool)},
		Roles:                 roles,
		Audit:                 auditinfra.NewAuditStore(pool),
		Tx:                    database.NewTxManager(pool),
		Outbox:                auditinfra.NewOutboxStore(pool),
		Throttle:              security.NewPGThrottle(pool),
		Clock:                 clock.System{},
		AuthUIBaseURL:         cfg.AuthUIBaseURL,
		InvitationMaxAttempts: cfg.InvitationMaxAttempts,
		InvitationWindow:      cfg.InvitationWindow,
	})
}

type userDirectory struct {
	users *identityinfra.UserStore
}

func (d *userDirectory) ExistsByEmail(ctx context.Context, email string) (bool, error) {
	_, err := d.users.FindByEmail(ctx, email)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, identitydomain.ErrNotFound) {
		return false, nil
	}
	return false, err
}

func (d *userDirectory) FindByID(ctx context.Context, id string) (tenancydomain.UserSummary, error) {
	user, err := d.users.FindByID(ctx, id)
	if err != nil {
		if errors.Is(err, identitydomain.ErrNotFound) {
			return tenancydomain.UserSummary{}, tenancydomain.ErrNotFound
		}
		return tenancydomain.UserSummary{}, err
	}
	return userSummary(user), nil
}

func (d *userDirectory) FindByEmail(ctx context.Context, email string) (tenancydomain.UserSummary, error) {
	user, err := d.users.FindByEmail(ctx, email)
	if err != nil {
		if errors.Is(err, identitydomain.ErrNotFound) {
			return tenancydomain.UserSummary{}, tenancydomain.ErrNotFound
		}
		return tenancydomain.UserSummary{}, err
	}
	return userSummary(user), nil
}

func userSummary(user identitydomain.User) tenancydomain.UserSummary {
	return tenancydomain.UserSummary{
		ID: user.ID(), Email: user.Email(), DisplayName: user.DisplayName(), Status: string(user.Status()),
	}
}
