// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM 依赖装配与顶层 HTTP 组合（M1 骨架）
// +----------------------------------------------------------------------
package bootstrap

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"github.com/darkerjoe/liongo"
	"github.com/darkerjoe/liongo/ddd/application/command"
	"github.com/darkerjoe/liongo/ddd/application/query"
	ddservice "github.com/darkerjoe/liongo/ddd/application/service"
	applicationinfra "github.com/darkerjoe/lioniam/application/infra"
	applicationinterfaces "github.com/darkerjoe/lioniam/application/interfaces"
	applicationprojection "github.com/darkerjoe/lioniam/application/projection"
	applicationservice "github.com/darkerjoe/lioniam/application/service"
	auditinfra "github.com/darkerjoe/lioniam/audit/infra"
	auditinterfaces "github.com/darkerjoe/lioniam/audit/interfaces"
	auditservice "github.com/darkerjoe/lioniam/audit/service"
	authzinterfaces "github.com/darkerjoe/lioniam/authz/interfaces"
	authzservice "github.com/darkerjoe/lioniam/authz/service"
	identityinterfaces "github.com/darkerjoe/lioniam/identity/interfaces"
	identityservice "github.com/darkerjoe/lioniam/identity/service"
	oauthinfra "github.com/darkerjoe/lioniam/oauth/infra"
	"github.com/darkerjoe/lioniam/oauth/interfaces/protocol"
	oauthservice "github.com/darkerjoe/lioniam/oauth/service"
	"github.com/darkerjoe/lioniam/platform/config"
	"github.com/darkerjoe/lioniam/platform/crypto"
	"github.com/darkerjoe/lioniam/platform/database"
	platformobservability "github.com/darkerjoe/lioniam/platform/observability"
	tenancyinterfaces "github.com/darkerjoe/lioniam/tenancy/interfaces"
	tenancyservice "github.com/darkerjoe/lioniam/tenancy/service"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Application 是装配后的 LionIAM 应用。
type Application struct {
	Handler           http.Handler
	App               *liongo.App
	DB                *pgxpool.Pool
	Logger            *slog.Logger
	OAuth             *protocol.Handler
	MVC               http.Handler
	Metrics           *liongo.MetricsRegistry
	Services          *ddservice.Registry
	Auth              *identityservice.AuthService
	Authn             *identityservice.AuthenticationService
	AuthProviders     *identityservice.AuthProviderService
	Tenancy           *tenancyservice.Service
	Authz             *authzservice.Service
	Apps              *applicationservice.Service
	Flow              *oauthservice.FlowService
	OAuthSvc          *oauthservice.OAuthService
	Signer            *crypto.JWTSigner
	SigningKey        crypto.KeyProvider
	SigningKeyManager *oauthservice.SigningKeyService
	cfg               config.Config
}

// New 装配 App、数据库、MVC Fallback、OAuth 显式 handler 与顶层路由。
func New(ctx context.Context, cfg config.Config, logger *slog.Logger) (*Application, error) {
	if logger == nil {
		logger = slog.Default()
	}
	tracer := platformobservability.NewLogTracer(logger)

	var pool *pgxpool.Pool
	if cfg.DBDSN != "" {
		opened, err := database.Open(ctx, cfg.DBDSN, database.Options{
			MaxConns:       cfg.DBMaxConns,
			MinConns:       cfg.DBMinConns,
			ConnectTimeout: cfg.DBConnectTTL,
		})
		if err != nil {
			return nil, err
		}
		pool = opened
	}

	authzService, err := newAuthzService(pool)
	if err != nil {
		if pool != nil {
			pool.Close()
		}
		return nil, err
	}
	tenancyService, err := newTenancyService(pool, cfg, authzService)
	if err != nil {
		if pool != nil {
			pool.Close()
		}
		return nil, err
	}
	authService, err := newAuthService(pool, cfg, tenancyService, authzService)
	if err != nil {
		if pool != nil {
			pool.Close()
		}
		return nil, err
	}
	applicationService, err := newApplicationService(pool, cfg)
	if err != nil {
		if pool != nil {
			pool.Close()
		}
		return nil, err
	}
	authnService, err := newAuthenticationService(pool, cfg, applicationService)
	if err != nil {
		if pool != nil {
			pool.Close()
		}
		return nil, err
	}
	authProviderService, err := newAuthProviderService(pool)
	if err != nil {
		if pool != nil {
			pool.Close()
		}
		return nil, err
	}
	flowService, err := newOAuthFlowService(pool)
	if err != nil {
		if pool != nil {
			pool.Close()
		}
		return nil, err
	}
	fileKeys := crypto.NewFileKeyProvider(cfg.SigningKeyFile, cfg.SigningKeyKID, cfg.SigningKeyAlg)
	var signingKeys crypto.KeyProvider = fileKeys
	var signingKeyManager *oauthservice.SigningKeyService
	if pool != nil {
		keyStore := oauthinfra.NewSigningKeyStore(pool)
		signingKeys = oauthinfra.NewSigningKeyProvider(keyStore, fileKeys)
		signingKeyManager, err = oauthservice.NewSigningKeyService(keyStore)
		if err != nil {
			pool.Close()
			return nil, err
		}
	}
	signer := crypto.NewJWTSigner(signingKeys)
	oauthService, err := newOAuthService(pool, cfg, applicationService, authService, signingKeys, signer)
	if err != nil {
		if pool != nil {
			pool.Close()
		}
		return nil, err
	}
	var runtimeAPI *authzinterfaces.API
	if authzService != nil && oauthService != nil {
		runtimeAPI = &authzinterfaces.API{Service: authzService, Tokens: oauthService}
	}
	var applicationAPI *applicationinterfaces.API
	if applicationService != nil && oauthService != nil && authzService != nil {
		applicationAPI = &applicationinterfaces.API{
			Service: applicationService, Authz: authzService, Tokens: oauthService,
		}
	}
	metrics := liongo.NewMetricsRegistry()
	metrics.RegisterCollector(auditinfra.NewOutboxCollector(auditinfra.NewOutboxStore(pool), logger))
	if cfg.HistoryMode != "" && cfg.HistoryMode != config.HistoryModeLegacy {
		metrics.RegisterCollector(applicationinfra.NewHistoryCollector(pool,
			applicationprojection.ShadowHistoryProjectionName, logger))
	}
	if runtimeAPI != nil {
		roleQuery, queryErr := newRoleQuery(pool)
		if queryErr != nil {
			if pool != nil {
				pool.Close()
			}
			return nil, queryErr
		}
		platformAdminQuery, queryErr := newPlatformAdminQuery(pool)
		if queryErr != nil {
			if pool != nil {
				pool.Close()
			}
			return nil, queryErr
		}
		bindingQuery, queryErr := newRoleBindingQuery(pool)
		if queryErr != nil {
			if pool != nil {
				pool.Close()
			}
			return nil, queryErr
		}
		grantQuery, queryErr := newGrantQuery(pool)
		if queryErr != nil {
			if pool != nil {
				pool.Close()
			}
			return nil, queryErr
		}
		if roleQuery != nil && platformAdminQuery != nil && bindingQuery != nil && grantQuery != nil {
			roleQueries := query.NewDispatcher(query.MetricsMiddleware(metrics), query.TraceMiddleware(tracer))
			if err := query.RegisterTyped[authzservice.ListRolesQuery, authzservice.ListRolesResult](roleQueries, "authz.roles.list", func(ctx context.Context, q authzservice.ListRolesQuery) (authzservice.ListRolesResult, error) {
				return roleQuery.List(ctx, q)
			}); err != nil {
				if pool != nil {
					pool.Close()
				}
				return nil, err
			}
			if err := query.RegisterTyped[authzservice.ListPlatformAdminsQuery, authzservice.ListPlatformAdminsResult](roleQueries, "authz.platform_admins.list", func(ctx context.Context, q authzservice.ListPlatformAdminsQuery) (authzservice.ListPlatformAdminsResult, error) {
				return platformAdminQuery.List(ctx, q)
			}); err != nil {
				if pool != nil {
					pool.Close()
				}
				return nil, err
			}
			if err := query.RegisterTyped[authzservice.ListRoleBindingsQuery, authzservice.ListRoleBindingsResult](roleQueries, "authz.bindings.list", func(ctx context.Context, q authzservice.ListRoleBindingsQuery) (authzservice.ListRoleBindingsResult, error) {
				return bindingQuery.List(ctx, q)
			}); err != nil {
				if pool != nil {
					pool.Close()
				}
				return nil, err
			}
			if err := query.RegisterTyped[authzservice.ListAdminGrantsQuery, authzservice.ListAdminGrantsResult](roleQueries, "authz.grants.list", func(ctx context.Context, q authzservice.ListAdminGrantsQuery) (authzservice.ListAdminGrantsResult, error) {
				return grantQuery.List(ctx, q)
			}); err != nil {
				if pool != nil {
					pool.Close()
				}
				return nil, err
			}
			runtimeAPI.Queries = roleQueries
		}
	}
	if applicationAPI != nil {
		applicationQuery, queryErr := newApplicationQuery(pool)
		if queryErr != nil {
			if pool != nil {
				pool.Close()
			}
			return nil, queryErr
		}
		requestQuery, queryErr := newApplicationRequestQuery(pool)
		if queryErr != nil {
			if pool != nil {
				pool.Close()
			}
			return nil, queryErr
		}
		eventQuery, queryErr := newApplicationEventQuery(pool, cfg)
		if queryErr != nil {
			if pool != nil {
				pool.Close()
			}
			return nil, queryErr
		}
		if applicationQuery != nil && requestQuery != nil && eventQuery != nil {
			applicationQueries := query.NewDispatcher(query.MetricsMiddleware(metrics), query.TraceMiddleware(tracer))
			if err := query.RegisterTyped[applicationservice.ListApplicationsQuery, applicationservice.ListApplicationsResult](applicationQueries, "application.applications.list", func(ctx context.Context, q applicationservice.ListApplicationsQuery) (applicationservice.ListApplicationsResult, error) {
				return applicationQuery.List(ctx, q)
			}); err != nil {
				if pool != nil {
					pool.Close()
				}
				return nil, err
			}
			if err := query.RegisterTyped[applicationservice.ListApplicationRequestsQuery, applicationservice.ListApplicationRequestsResult](applicationQueries, "application.requests.list", func(ctx context.Context, q applicationservice.ListApplicationRequestsQuery) (applicationservice.ListApplicationRequestsResult, error) {
				return requestQuery.List(ctx, q)
			}); err != nil {
				if pool != nil {
					pool.Close()
				}
				return nil, err
			}
			if err := query.RegisterTyped[applicationservice.ListApplicationEventsQuery, applicationservice.ListApplicationEventsResult](applicationQueries, "application.events.list", func(ctx context.Context, q applicationservice.ListApplicationEventsQuery) (applicationservice.ListApplicationEventsResult, error) {
				return eventQuery.List(ctx, q)
			}); err != nil {
				if pool != nil {
					pool.Close()
				}
				return nil, err
			}
			applicationAPI.Queries = applicationQueries
		}
	}
	auditQueryService, err := newAuditQueryService(pool)
	if err != nil {
		if pool != nil {
			pool.Close()
		}
		return nil, err
	}
	var auditAPI *auditinterfaces.API
	if auditQueryService != nil && oauthService != nil && authzService != nil {
		auditStore := auditinfra.NewAuditStore(pool)
		auditIngestService, err := auditservice.NewIngestService(auditStore)
		if err != nil {
			if pool != nil {
				pool.Close()
			}
			return nil, err
		}
		auditCommands := command.NewDispatcher(command.MetricsMiddleware(metrics), command.TraceMiddleware(tracer))
		if err := command.RegisterTyped[auditservice.IngestAuditCommand](auditCommands, "audit.ingest", func(ctx context.Context, cmd auditservice.IngestAuditCommand) error {
			return auditIngestService.Ingest(ctx, cmd)
		}); err != nil {
			if pool != nil {
				pool.Close()
			}
			return nil, err
		}
		auditQueries := query.NewDispatcher(query.MetricsMiddleware(metrics), query.TraceMiddleware(tracer))
		if err := query.RegisterTyped[auditservice.ListAuditEventsQuery, auditservice.ListAuditEventsResult](auditQueries, "audit.list", func(ctx context.Context, q auditservice.ListAuditEventsQuery) (auditservice.ListAuditEventsResult, error) {
			return auditQueryService.List(ctx, q.Filter)
		}); err != nil {
			if pool != nil {
				pool.Close()
			}
			return nil, err
		}
		auditAPI = &auditinterfaces.API{
			Service: auditQueryService, Queries: auditQueries, Commands: auditCommands,
			Ingest: auditIngestService, Tokens: oauthService, Authz: authzService, Writer: auditStore,
		}
	}
	var identityAPI *identityinterfaces.API
	if authService != nil && oauthService != nil && authzService != nil {
		userQuery, queryErr := newUserQuery(pool)
		if queryErr != nil {
			if pool != nil {
				pool.Close()
			}
			return nil, queryErr
		}
		registrationQuery, queryErr := newRegistrationQuery(pool)
		if queryErr != nil {
			if pool != nil {
				pool.Close()
			}
			return nil, queryErr
		}
		var identityQueries *query.Dispatcher
		if userQuery != nil && registrationQuery != nil {
			identityQueries = query.NewDispatcher(query.MetricsMiddleware(metrics), query.TraceMiddleware(tracer))
			if err := query.RegisterTyped[identityservice.ListUsersQuery, identityservice.ListUsersResult](identityQueries, "identity.users.list", func(ctx context.Context, q identityservice.ListUsersQuery) (identityservice.ListUsersResult, error) {
				return userQuery.List(ctx, q)
			}); err != nil {
				if pool != nil {
					pool.Close()
				}
				return nil, err
			}
			if err := query.RegisterTyped[identityservice.ListRegistrationRequestsQuery, identityservice.ListRegistrationRequestsResult](identityQueries, "identity.registrations.list", func(ctx context.Context, q identityservice.ListRegistrationRequestsQuery) (identityservice.ListRegistrationRequestsResult, error) {
				return registrationQuery.List(ctx, q)
			}); err != nil {
				if pool != nil {
					pool.Close()
				}
				return nil, err
			}
		}
		identityAPI = &identityinterfaces.API{
			Service: authService, Providers: authProviderService, Queries: identityQueries,
			Authz: authzService, Tokens: oauthService,
		}
	}
	var tenancyAPI *tenancyinterfaces.API
	if tenancyService != nil && oauthService != nil && authzService != nil {
		tenantQuery, queryErr := newTenantQuery(pool)
		if queryErr != nil {
			if pool != nil {
				pool.Close()
			}
			return nil, queryErr
		}
		invitationQuery, queryErr := newInvitationQuery(pool)
		if queryErr != nil {
			if pool != nil {
				pool.Close()
			}
			return nil, queryErr
		}
		memberQuery, queryErr := newMemberQuery(pool)
		if queryErr != nil {
			if pool != nil {
				pool.Close()
			}
			return nil, queryErr
		}
		var tenancyQueries *query.Dispatcher
		if tenantQuery != nil && invitationQuery != nil && memberQuery != nil {
			tenancyQueries = query.NewDispatcher(query.MetricsMiddleware(metrics), query.TraceMiddleware(tracer))
			if err := query.RegisterTyped[tenancyservice.ListTenantsQuery, tenancyservice.ListTenantsResult](tenancyQueries, "tenancy.list", func(ctx context.Context, q tenancyservice.ListTenantsQuery) (tenancyservice.ListTenantsResult, error) {
				return tenantQuery.List(ctx, q)
			}); err != nil {
				if pool != nil {
					pool.Close()
				}
				return nil, err
			}
			if err := query.RegisterTyped[tenancyservice.ListInvitationsQuery, tenancyservice.ListInvitationsResult](tenancyQueries, "tenancy.invitations.list", func(ctx context.Context, q tenancyservice.ListInvitationsQuery) (tenancyservice.ListInvitationsResult, error) {
				return invitationQuery.List(ctx, q)
			}); err != nil {
				if pool != nil {
					pool.Close()
				}
				return nil, err
			}
			if err := query.RegisterTyped[tenancyservice.ListMembersQuery, tenancyservice.ListMembersResult](tenancyQueries, "tenancy.members.list", func(ctx context.Context, q tenancyservice.ListMembersQuery) (tenancyservice.ListMembersResult, error) {
				return memberQuery.List(ctx, q)
			}); err != nil {
				if pool != nil {
					pool.Close()
				}
				return nil, err
			}
		}
		tenancyAPI = &tenancyinterfaces.API{Service: tenancyService, Queries: tenancyQueries, Authz: authzService, Tokens: oauthService}
	}
	controller := &identityinterfaces.AuthController{
		Service:            authService,
		Authentication:     authnService,
		AccountBinding:     authnService,
		SessionReader:      authService,
		FlowService:        flowService,
		CookieSecure:       cfg.CookieSecure,
		SessionAbsoluteTTL: cfg.SessionAbsoluteTTL,
		PublicURL:          cfg.PublicURL,
	}
	mvcDispatcher, err := newMVCDispatcher(controller, tracer)
	if err != nil {
		if pool != nil {
			pool.Close()
		}
		return nil, err
	}

	app, err := liongo.New(liongo.Options{
		APIUseRoute:     true,
		Fallback:        mvcDispatcher,
		Addr:            cfg.HTTPAddr,
		ReadTimeout:     15 * time.Second,
		WriteTimeout:    30 * time.Second,
		IdleTimeout:     60 * time.Second,
		ShutdownTimeout: 10 * time.Second,
		Metrics:         metrics,
		Tracer:          tracer,
	})
	if err != nil {
		if pool != nil {
			pool.Close()
		}
		return nil, err
	}

	if err := registerRoutes(app, pool); err != nil {
		if pool != nil {
			pool.Close()
		}
		return nil, err
	}
	if err := registerRuntimeRoutes(app, runtimeAPI); err != nil {
		if pool != nil {
			pool.Close()
		}
		return nil, err
	}
	if err := registerAdminRoutes(app, runtimeAPI); err != nil {
		if pool != nil {
			pool.Close()
		}
		return nil, err
	}
	if err := registerApplicationRoutes(app, applicationAPI); err != nil {
		if pool != nil {
			pool.Close()
		}
		return nil, err
	}
	if err := registerAuditRoutes(app, auditAPI); err != nil {
		if pool != nil {
			pool.Close()
		}
		return nil, err
	}
	enrollmentAPI := &identityinterfaces.EnrollmentAPI{
		Authentication: authnService, Tokens: oauthService, Codes: oauthService,
	}
	if err := registerEnrollmentRoutes(app, enrollmentAPI); err != nil {
		if pool != nil {
			pool.Close()
		}
		return nil, err
	}
	if err := registerIdentityAdminRoutes(app, identityAPI); err != nil {
		if pool != nil {
			pool.Close()
		}
		return nil, err
	}
	if err := registerTenancyAdminRoutes(app, tenancyAPI); err != nil {
		if pool != nil {
			pool.Close()
		}
		return nil, err
	}

	oauthHandler := protocol.NewHandler(cfg.PublicURL, oauthService, signingKeys, cfg.SigningKeyAlg)
	oauthHandler.CookieSecure = cfg.CookieSecure
	handler := newHTTPHandler(app, oauthHandler, metrics, logger)

	return &Application{
		Handler:           handler,
		App:               app,
		DB:                pool,
		Logger:            logger,
		OAuth:             oauthHandler,
		MVC:               mvcDispatcher,
		Metrics:           metrics,
		Services:          newServiceRegistry(),
		Auth:              authService,
		Authn:             authnService,
		AuthProviders:     authProviderService,
		Tenancy:           tenancyService,
		Authz:             authzService,
		Apps:              applicationService,
		Flow:              flowService,
		OAuthSvc:          oauthService,
		Signer:            signer,
		SigningKey:        signingKeys,
		SigningKeyManager: signingKeyManager,
		cfg:               cfg,
	}, nil
}

// Close 释放数据库连接与应用资源。
func (a *Application) Close() {
	if a == nil {
		return
	}
	if a.DB != nil {
		a.DB.Close()
	}
	if a.App != nil {
		_ = a.App.Close()
	}
}
