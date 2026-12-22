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
	"errors"

	"github.com/darkerjoe/liongo/ddd"
	auditinfra "github.com/darkerjoe/lioniam/audit/infra"
	authzinfra "github.com/darkerjoe/lioniam/authz/infra"
	authzservice "github.com/darkerjoe/lioniam/authz/service"
	identitydomain "github.com/darkerjoe/lioniam/identity/domain"
	identityinfra "github.com/darkerjoe/lioniam/identity/infra"
	identityservice "github.com/darkerjoe/lioniam/identity/service"
	oauthinfra "github.com/darkerjoe/lioniam/oauth/infra"
	oauthservice "github.com/darkerjoe/lioniam/oauth/service"
	"github.com/darkerjoe/lioniam/platform/clock"
	"github.com/darkerjoe/lioniam/platform/config"
	"github.com/darkerjoe/lioniam/platform/crypto"
	"github.com/darkerjoe/lioniam/platform/database"
	"github.com/darkerjoe/lioniam/platform/security"
	tenancyinfra "github.com/darkerjoe/lioniam/tenancy/infra"
	tenancyservice "github.com/darkerjoe/lioniam/tenancy/service"
	"github.com/jackc/pgx/v5/pgxpool"
)

// newServiceRegistry 创建 DDD Registry；当前阶段业务用例由 service 层直接装配。
func newServiceRegistry() *ddd.Registry {
	return ddd.NewRegistry()
}

func newAuthService(pool *pgxpool.Pool, cfg config.Config, tenancy *tenancyservice.Service) (*identityservice.AuthService, error) {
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

func newOAuthFlowService(pool *pgxpool.Pool) (*oauthservice.FlowService, error) {
	if pool == nil {
		return nil, nil
	}
	return oauthservice.NewFlowService(oauthinfra.NewFlowStore(pool))
}

func newAuthzService(pool *pgxpool.Pool) (*authzservice.Service, error) {
	if pool == nil {
		return nil, nil
	}
	return authzservice.New(authzinfra.NewRoleStore(pool))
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
