// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: DDD 用例服务注册表与认证服务装配
// +----------------------------------------------------------------------
package bootstrap

import (
	"github.com/darkerjoe/liongo/ddd"
	auditinfra "github.com/darkerjoe/lioniam/audit/infra"
	identityinfra "github.com/darkerjoe/lioniam/identity/infra"
	identityservice "github.com/darkerjoe/lioniam/identity/service"
	"github.com/darkerjoe/lioniam/platform/config"
	"github.com/darkerjoe/lioniam/platform/database"
	"github.com/jackc/pgx/v5/pgxpool"
)

// newServiceRegistry 创建 DDD Registry；当前阶段业务用例由 service 层直接装配。
func newServiceRegistry() *ddd.Registry {
	return ddd.NewRegistry()
}

func newAuthService(pool *pgxpool.Pool, cfg config.Config) (*identityservice.AuthService, error) {
	if pool == nil {
		return nil, nil
	}
	return identityservice.New(identityservice.Options{
		Users:              identityinfra.NewUserStore(pool),
		Credentials:        identityinfra.NewCredentialStore(pool),
		Sessions:           identityinfra.NewSessionStore(pool),
		Tokens:             identityinfra.NewTokenStore(pool),
		Registrations:      identityinfra.NewRegistrationStore(pool),
		Tx:                 database.NewTxManager(pool),
		Outbox:             auditinfra.NewOutboxStore(pool),
		AuthUIBaseURL:      cfg.AuthUIBaseURL,
		SessionIdleTTL:     cfg.SessionIdleTTL,
		SessionAbsoluteTTL: cfg.SessionAbsoluteTTL,
	})
}
