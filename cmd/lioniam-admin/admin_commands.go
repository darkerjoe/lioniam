// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: M2 运维 CLI：平台管理员引导、租户、注册审核与邀请
// +----------------------------------------------------------------------
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	applicationdomain "github.com/darkerjoe/lioniam/application/domain"
	applicationservice "github.com/darkerjoe/lioniam/application/service"
	authzinfra "github.com/darkerjoe/lioniam/authz/infra"
	"github.com/darkerjoe/lioniam/bootstrap"
	identitydomain "github.com/darkerjoe/lioniam/identity/domain"
	identityinfra "github.com/darkerjoe/lioniam/identity/infra"
	identityservice "github.com/darkerjoe/lioniam/identity/service"
	oauthservice "github.com/darkerjoe/lioniam/oauth/service"
	"github.com/darkerjoe/lioniam/platform/config"
	"github.com/darkerjoe/lioniam/platform/logging"
	tenancyservice "github.com/darkerjoe/lioniam/tenancy/service"
)

func withCLIApp(fn func(context.Context, *bootstrap.Application, config.Config) error) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	if strings.TrimSpace(cfg.DBDSN) == "" {
		return fmt.Errorf("LIONIAM_DB_DSN is required for this command")
	}
	logger := logging.New(os.Stderr, cfg.LogLevel, cfg.LogFormat)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	app, err := bootstrap.New(ctx, cfg, logger)
	if err != nil {
		return err
	}
	defer app.Close()
	if app.Auth == nil || app.Tenancy == nil || app.Authz == nil {
		return fmt.Errorf("auth/tenancy/authz services are unavailable")
	}
	return fn(ctx, app, cfg)
}

func bootstrapAdmin(args []string) error {
	fs := flag.NewFlagSet("bootstrap-admin", flag.ContinueOnError)
	email := fs.String("email", "", "admin email (required)")
	password := fs.String("password", "", "admin password (required, min 12 characters)")
	displayName := fs.String("display-name", "", "display name")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *email == "" || *password == "" {
		return fmt.Errorf("-email and -password are required")
	}
	return withCLIApp(func(ctx context.Context, app *bootstrap.Application, _ config.Config) error {
		user, err := app.Auth.BootstrapActiveUser(ctx, *email, *displayName, *password)
		if err != nil {
			return err
		}
		if err := authzinfra.NewPlatformAdminStore(app.DB).Grant(ctx, user.ID(), ""); err != nil {
			return err
		}
		fmt.Printf("platform admin ready: user_id=%s email=%s\n", user.ID(), user.Email())
		return nil
	})
}

func createTenant(args []string) error {
	fs := flag.NewFlagSet("create-tenant", flag.ContinueOnError)
	name := fs.String("name", "", "tenant name (required)")
	slug := fs.String("slug", "", "tenant slug (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *name == "" || *slug == "" {
		return fmt.Errorf("-name and -slug are required")
	}
	return withCLIApp(func(ctx context.Context, app *bootstrap.Application, _ config.Config) error {
		tenant, err := app.Tenancy.CreateTenant(ctx, tenancyservice.CreateTenantInput{Name: *name, Slug: *slug})
		if err != nil {
			return err
		}
		fmt.Printf("tenant ready: id=%s slug=%s\n", tenant.ID(), tenant.Slug())
		if role, err := app.Authz.FindRoleByCode(ctx, tenant.ID(), "tenant_admin"); err == nil {
			fmt.Printf("tenant_admin role: id=%s code=%s\n", role.ID, role.Code)
		}
		return nil
	})
}

func approveRegistration(args []string) error {
	fs := flag.NewFlagSet("approve-registration", flag.ContinueOnError)
	reviewerEmail := fs.String("reviewer-email", "", "platform admin email (required)")
	requestID := fs.String("request-id", "", "registration request ID")
	email := fs.String("email", "", "applicant email (used when -request-id is empty)")
	printLink := fs.Bool("print-link", false, "print the activation link (development only)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *reviewerEmail == "" || (*requestID == "" && *email == "") {
		return fmt.Errorf("-reviewer-email and one of -request-id/-email are required")
	}
	return withCLIApp(func(ctx context.Context, app *bootstrap.Application, cfg config.Config) error {
		users := identityinfra.NewUserStore(app.DB)
		reviewer, err := users.FindByEmail(ctx, normalizeCLIEmail(*reviewerEmail))
		if err != nil {
			return fmt.Errorf("reviewer not found: %w", err)
		}
		ok, err := authzinfra.NewPlatformAdminStore(app.DB).IsPlatformAdmin(ctx, reviewer.ID())
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("reviewer is not a platform admin")
		}
		id := strings.TrimSpace(*requestID)
		if id == "" {
			request, err := identityinfra.NewRegistrationStore(app.DB).FindPendingReviewByEmail(ctx, normalizeCLIEmail(*email))
			if err != nil {
				if errors.Is(err, identitydomain.ErrNotFound) {
					return fmt.Errorf("no pending-review registration found for %s", *email)
				}
				return err
			}
			id = request.ID
		}
		result, err := app.Auth.ApproveRegistration(ctx, identityservice.ApproveRegistrationInput{
			RequestID: id, ReviewerUserID: reviewer.ID(),
		})
		if err != nil {
			return err
		}
		fmt.Printf("registration approved: request_id=%s user_id=%s\n", result.RequestID, result.UserID)
		if *printLink {
			printDevLink(cfg, "/activate", result.ActivationToken)
		} else {
			fmt.Println("activation email queued in outbox; run the worker with SMTP configured")
		}
		return nil
	})
}

func rejectRegistration(args []string) error {
	fs := flag.NewFlagSet("reject-registration", flag.ContinueOnError)
	reviewerEmail := fs.String("reviewer-email", "", "platform admin email (required)")
	requestID := fs.String("request-id", "", "registration request ID")
	email := fs.String("email", "", "applicant email (used when -request-id is empty)")
	reason := fs.String("reason", "", "reject reason")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *reviewerEmail == "" || (*requestID == "" && *email == "") {
		return fmt.Errorf("-reviewer-email and one of -request-id/-email are required")
	}
	return withCLIApp(func(ctx context.Context, app *bootstrap.Application, _ config.Config) error {
		users := identityinfra.NewUserStore(app.DB)
		reviewer, err := users.FindByEmail(ctx, normalizeCLIEmail(*reviewerEmail))
		if err != nil {
			return fmt.Errorf("reviewer not found: %w", err)
		}
		ok, err := authzinfra.NewPlatformAdminStore(app.DB).IsPlatformAdmin(ctx, reviewer.ID())
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("reviewer is not a platform admin")
		}
		id := strings.TrimSpace(*requestID)
		if id == "" {
			request, err := identityinfra.NewRegistrationStore(app.DB).FindPendingReviewByEmail(ctx, normalizeCLIEmail(*email))
			if err != nil {
				if errors.Is(err, identitydomain.ErrNotFound) {
					return fmt.Errorf("no pending-review registration found for %s", *email)
				}
				return err
			}
			id = request.ID
		}
		if err := app.Auth.RejectRegistration(ctx, id, reviewer.ID(), *reason); err != nil {
			return err
		}
		fmt.Printf("registration rejected: request_id=%s\n", id)
		return nil
	})
}

func inviteUser(args []string) error {
	fs := flag.NewFlagSet("invite", flag.ContinueOnError)
	tenantID := fs.String("tenant-id", "", "tenant ID (required)")
	email := fs.String("email", "", "invitee email (required)")
	invitedBy := fs.String("invited-by", "", "inviter email")
	roleCodes := fs.String("role-codes", "", "comma-separated tenant role codes, e.g. tenant_admin")
	printLink := fs.Bool("print-link", false, "print the invitation link (development only)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *tenantID == "" || *email == "" {
		return fmt.Errorf("-tenant-id and -email are required")
	}
	return withCLIApp(func(ctx context.Context, app *bootstrap.Application, cfg config.Config) error {
		invitedByID := ""
		if strings.TrimSpace(*invitedBy) != "" {
			user, err := identityinfra.NewUserStore(app.DB).FindByEmail(ctx, normalizeCLIEmail(*invitedBy))
			if err != nil {
				return fmt.Errorf("inviter not found: %w", err)
			}
			invitedByID = user.ID()
		}
		var roleIDs []string
		for _, code := range strings.Split(*roleCodes, ",") {
			code = strings.TrimSpace(code)
			if code == "" {
				continue
			}
			role, err := app.Authz.FindRoleByCode(ctx, *tenantID, code)
			if err != nil {
				return fmt.Errorf("role %q not found in tenant: %w", code, err)
			}
			roleIDs = append(roleIDs, role.ID)
		}
		result, err := app.Tenancy.Invite(ctx, tenancyservice.InviteInput{
			TenantID: *tenantID, Email: *email, InvitedByUserID: invitedByID, RoleIDs: roleIDs,
		})
		if err != nil {
			return err
		}
		fmt.Printf("invitation ready: id=%s expires_at=%s\n", result.InvitationID, result.ExpiresAt.Format(time.RFC3339))
		if *printLink {
			printDevLink(cfg, "/activate", result.Token)
		} else {
			fmt.Println("invitation email queued in outbox; run the worker with SMTP configured")
		}
		return nil
	})
}

func createApplication(args []string) error {
	fs := flag.NewFlagSet("create-app", flag.ContinueOnError)
	name := fs.String("name", "", "application name (required)")
	slug := fs.String("slug", "", "application slug (required)")
	clientType := fs.String("client-type", "confidential", "confidential or public")
	authMethod := fs.String("auth-method", "", "client_secret_basic, client_secret_post or none")
	requirePKCE := fs.Bool("require-pkce", true, "require PKCE S256 for authorization code requests")
	redirectURIs := fs.String("redirect-uris", "", "comma-separated redirect URIs")
	postLogoutURIs := fs.String("post-logout-uris", "", "comma-separated post logout redirect URIs")
	grantTypes := fs.String("grant-types", "authorization_code,refresh_token", "comma-separated grant types")
	scopes := fs.String("scopes", "openid,profile,email", "comma-separated allowed scopes")
	claimPolicy := fs.String("claim-policy", "", "claim policy JSON, e.g. {\"id_token\":[\"name\"],\"userinfo\":[\"name\"]}")
	branding := fs.String("branding", "", "branding JSON, e.g. {\"display_name\":\"Demo\"}")
	createdBy := fs.String("created-by", "", "creator email")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *name == "" || *slug == "" {
		return fmt.Errorf("-name and -slug are required")
	}
	return withCLIApp(func(ctx context.Context, app *bootstrap.Application, _ config.Config) error {
		if app.Apps == nil {
			return fmt.Errorf("application service is unavailable")
		}
		ct := applicationdomain.ClientType(strings.TrimSpace(*clientType))
		method := applicationdomain.AuthMethod(strings.TrimSpace(*authMethod))
		if method == "" {
			if ct == applicationdomain.ClientPublic {
				method = applicationdomain.AuthMethodNone
			} else {
				method = applicationdomain.AuthMethodBasic
			}
		}
		createdByID := ""
		if strings.TrimSpace(*createdBy) != "" {
			user, err := identityinfra.NewUserStore(app.DB).FindByEmail(ctx, normalizeCLIEmail(*createdBy))
			if err != nil {
				return fmt.Errorf("creator not found: %w", err)
			}
			createdByID = user.ID()
		}
		var policy *applicationdomain.ClaimPolicy
		if strings.TrimSpace(*claimPolicy) != "" {
			parsed, err := applicationdomain.ParseClaimPolicy([]byte(*claimPolicy))
			if err != nil {
				return err
			}
			policy = &parsed
		}
		parsedBranding, err := applicationdomain.ParseBranding([]byte(*branding))
		if err != nil {
			return err
		}
		created, secret, err := app.Apps.Create(ctx, applicationservice.CreateInput{
			Name: *name, Slug: *slug, ClientType: ct, TokenEndpointAuthMethod: method, RequirePKCE: requirePKCE,
			AllowedGrantTypes: splitCSV(*grantTypes), RedirectURIs: splitCSV(*redirectURIs),
			PostLogoutRedirectURIs: splitCSV(*postLogoutURIs), AllowedScopes: splitCSV(*scopes),
			ClaimPolicy: policy, Branding: parsedBranding, CreatedByUserID: createdByID,
		})
		if err != nil {
			return err
		}
		fmt.Printf("application ready: client_id=%s app_id=%s slug=%s\n", created.AppID(), created.AppID(), created.Slug())
		if secret != "" {
			fmt.Printf("client_secret=%s\n", secret)
			fmt.Println("client_secret is shown once; store it securely and do not commit it")
		}
		return nil
	})
}

func ensureAdminClient(args []string) error {
	fs := flag.NewFlagSet("ensure-admin-client", flag.ContinueOnError)
	redirectURI := fs.String("redirect-uri", "http://127.0.0.1:5180/admin/oauth/callback", "admin OAuth callback URI")
	postLogoutURI := fs.String("post-logout-uri", "http://127.0.0.1:5180/admin/", "admin post logout redirect URI")
	if err := fs.Parse(args); err != nil {
		return err
	}
	return withCLIApp(func(ctx context.Context, app *bootstrap.Application, _ config.Config) error {
		if app.Apps == nil {
			return fmt.Errorf("application service is unavailable")
		}
		adminPolicy, err := applicationdomain.ParseClaimPolicy([]byte(applicationdomain.AdminClaimPolicyJSON))
		if err != nil {
			return err
		}
		adminBranding, err := applicationdomain.ParseBranding([]byte(`{"display_name":"LionIAM Admin"}`))
		if err != nil {
			return err
		}
		if existing, err := app.Apps.FindBySlug(ctx, "iam-admin"); err == nil {
			if _, err := app.Apps.UpdateClient(ctx, applicationservice.UpdateClientInput{
				AppID: existing.AppID(), Name: "LionIAM Admin",
				AllowedGrantTypes: []string{"authorization_code"}, RedirectURIs: []string{*redirectURI},
				PostLogoutRedirectURIs: []string{*postLogoutURI},
				AllowedScopes:          []string{"openid", "profile", "iam.runtime", "iam.admin"},
				ClaimPolicy:            &adminPolicy,
				Branding:               adminBranding,
			}); err != nil {
				return err
			}
			fmt.Printf("iam-admin client ready: client_id=%s app_id=%s\n", existing.AppID(), existing.AppID())
			fmt.Printf("VITE_IAM_ADMIN_CLIENT_ID=%s\n", existing.AppID())
			return nil
		} else if err != applicationdomain.ErrNotFound {
			return err
		}
		created, _, err := app.Apps.Create(ctx, applicationservice.CreateInput{
			Name: "LionIAM Admin", Slug: "iam-admin", ClientType: applicationdomain.ClientPublic,
			TokenEndpointAuthMethod: applicationdomain.AuthMethodNone,
			AllowedGrantTypes:       []string{"authorization_code"}, RedirectURIs: []string{*redirectURI},
			PostLogoutRedirectURIs: []string{*postLogoutURI},
			AllowedScopes:          []string{"openid", "profile", "iam.runtime", "iam.admin"},
			ClaimPolicy:            &adminPolicy,
			Branding:               adminBranding,
		})
		if err != nil {
			return err
		}
		fmt.Printf("iam-admin client ready: client_id=%s app_id=%s\n", created.AppID(), created.AppID())
		fmt.Printf("VITE_IAM_ADMIN_CLIENT_ID=%s\n", created.AppID())
		return nil
	})
}

func setUserProfile(args []string) error {
	fs := flag.NewFlagSet("set-user-profile", flag.ContinueOnError)
	email := fs.String("email", "", "user email (required)")
	displayName := fs.String("display-name", "", "display name")
	locale := fs.String("locale", "", "BCP 47 locale, e.g. en-US")
	timezone := fs.String("timezone", "", "IANA timezone, e.g. UTC")
	profileClaims := fs.String("profile-claims", "", "profile claims JSON object")
	profileFile := fs.String("profile-file", "", "path to profile claims JSON file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*email) == "" {
		return fmt.Errorf("-email is required")
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	if !set["display-name"] && !set["locale"] && !set["timezone"] && !set["profile-claims"] && !set["profile-file"] {
		return fmt.Errorf("at least one profile field is required")
	}
	if set["profile-claims"] && set["profile-file"] {
		return fmt.Errorf("-profile-claims and -profile-file cannot be combined")
	}
	input := identityservice.UpdateUserProfileInput{}
	if set["display-name"] {
		input.DisplayName = displayName
	}
	if set["locale"] {
		input.Locale = locale
	}
	if set["timezone"] {
		input.Timezone = timezone
	}
	if set["profile-claims"] {
		input.ProfileClaims = []byte(*profileClaims)
	}
	if set["profile-file"] {
		contents, err := os.ReadFile(*profileFile)
		if err != nil {
			return err
		}
		input.ProfileClaims = contents
	}
	return withCLIApp(func(ctx context.Context, app *bootstrap.Application, _ config.Config) error {
		user, err := identityinfra.NewUserStore(app.DB).FindByEmail(ctx, normalizeCLIEmail(*email))
		if err != nil {
			return err
		}
		updated, err := app.Auth.UpdateUserProfile(ctx, user.ID(), "", input)
		if err != nil {
			return err
		}
		fmt.Printf("user profile updated: user_id=%s email=%s\n", updated.ID(), updated.Email())
		return nil
	})
}

func setClaimPolicy(args []string) error {
	fs := flag.NewFlagSet("set-claim-policy", flag.ContinueOnError)
	slug := fs.String("slug", "", "client slug (required)")
	policy := fs.String("policy", "", "claim policy JSON (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*slug) == "" || strings.TrimSpace(*policy) == "" {
		return fmt.Errorf("-slug and -policy are required")
	}
	return withCLIApp(func(ctx context.Context, app *bootstrap.Application, _ config.Config) error {
		if app.Apps == nil {
			return fmt.Errorf("application service is unavailable")
		}
		existing, err := app.Apps.FindBySlug(ctx, strings.TrimSpace(*slug))
		if err != nil {
			return err
		}
		parsed, err := applicationdomain.ParseClaimPolicy([]byte(*policy))
		if err != nil {
			return err
		}
		updated, err := app.Apps.UpdateClient(ctx, applicationservice.UpdateClientInput{
			AppID: existing.AppID(), Name: existing.Name(), TokenEndpointAuthMethod: existing.TokenEndpointAuthMethod(),
			AllowedGrantTypes: existing.AllowedGrantTypes(), RedirectURIs: existing.RedirectURIs(),
			PostLogoutRedirectURIs: existing.PostLogoutRedirectURIs(), AllowedScopes: existing.AllowedScopes(),
			ClaimPolicy: &parsed, Branding: existing.Branding(),
		})
		if err != nil {
			return err
		}
		fmt.Printf("claim policy updated: slug=%s client_id=%s\n", updated.Slug(), updated.AppID())
		return nil
	})
}

func createApplicationRequest(args []string) error {
	fs := flag.NewFlagSet("create-app-request", flag.ContinueOnError)
	applicantEmail := fs.String("applicant-email", "", "applicant email (required)")
	name := fs.String("name", "", "application name (required)")
	slug := fs.String("slug", "", "application slug (required)")
	redirectURIs := fs.String("redirect-uris", "", "comma-separated redirect URIs")
	postLogoutURIs := fs.String("post-logout-uris", "", "comma-separated post logout redirect URIs")
	grantTypes := fs.String("grant-types", "", "comma-separated grant types")
	scopes := fs.String("scopes", "", "comma-separated scopes")
	catalogFile := fs.String("catalog-file", "", "path to permission catalog JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *applicantEmail == "" || *name == "" || *slug == "" {
		return fmt.Errorf("-applicant-email, -name and -slug are required")
	}
	return withCLIApp(func(ctx context.Context, app *bootstrap.Application, _ config.Config) error {
		applicant, err := identityinfra.NewUserStore(app.DB).FindByEmail(ctx, normalizeCLIEmail(*applicantEmail))
		if err != nil {
			return fmt.Errorf("applicant not found: %w", err)
		}
		var catalog []byte
		if strings.TrimSpace(*catalogFile) != "" {
			catalog, err = os.ReadFile(*catalogFile)
			if err != nil {
				return fmt.Errorf("read catalog file: %w", err)
			}
		}
		request, err := app.Apps.CreateRequest(ctx, applicationservice.CreateRequestInput{
			ApplicantUserID: applicant.ID(), Name: *name, Slug: *slug,
			RedirectURIs: splitCSV(*redirectURIs), PostLogoutRedirectURIs: splitCSV(*postLogoutURIs),
			AllowedGrantTypes: splitCSV(*grantTypes), AllowedScopes: splitCSV(*scopes), PermissionCatalog: catalog,
		})
		if err != nil {
			return err
		}
		fmt.Printf("application request ready: id=%s status=%s slug=%s\n", request.ID(), request.Status(), request.Slug())
		return nil
	})
}

func listApplicationRequests(args []string) error {
	fs := flag.NewFlagSet("list-app-requests", flag.ContinueOnError)
	status := fs.String("status", "", "pending_review, approved, rejected or cancelled")
	limit := fs.Int("limit", 50, "page size")
	offset := fs.Int("offset", 0, "offset")
	if err := fs.Parse(args); err != nil {
		return err
	}
	return withCLIApp(func(ctx context.Context, app *bootstrap.Application, _ config.Config) error {
		requests, err := app.Apps.ListRequests(ctx, applicationdomain.RequestStatus(strings.TrimSpace(*status)), *limit, *offset)
		if err != nil {
			return err
		}
		for _, request := range requests {
			fmt.Printf("%s\t%s\t%s\t%s\t%s\n", request.ID(), request.Status(), request.Slug(), request.Name(), request.ApplicantUserID())
		}
		return nil
	})
}

func approveApplicationRequest(args []string) error {
	fs := flag.NewFlagSet("approve-app-request", flag.ContinueOnError)
	requestID := fs.String("request-id", "", "application request ID (required)")
	reviewerEmail := fs.String("reviewer-email", "", "platform admin email (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *requestID == "" || *reviewerEmail == "" {
		return fmt.Errorf("-request-id and -reviewer-email are required")
	}
	return withCLIApp(func(ctx context.Context, app *bootstrap.Application, _ config.Config) error {
		reviewer, err := identityinfra.NewUserStore(app.DB).FindByEmail(ctx, normalizeCLIEmail(*reviewerEmail))
		if err != nil {
			return fmt.Errorf("reviewer not found: %w", err)
		}
		result, err := app.Apps.ApproveRequest(ctx, applicationservice.ApproveRequestInput{
			RequestID: *requestID, ReviewerUserID: reviewer.ID(),
		})
		if err != nil {
			return err
		}
		fmt.Printf("application request approved: request_id=%s app_id=%s client_id=%s slug=%s\n",
			result.Request.ID(), result.App.AppID(), result.App.AppID(), result.App.Slug())
		if result.Secret != "" {
			fmt.Printf("client_secret=%s\n", result.Secret)
			fmt.Println("client_secret is shown once; store it securely and do not commit it")
		}
		return nil
	})
}

func rejectApplicationRequest(args []string) error {
	fs := flag.NewFlagSet("reject-app-request", flag.ContinueOnError)
	requestID := fs.String("request-id", "", "application request ID (required)")
	reviewerEmail := fs.String("reviewer-email", "", "platform admin email (required)")
	reason := fs.String("reason", "", "reject reason (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *requestID == "" || *reviewerEmail == "" || *reason == "" {
		return fmt.Errorf("-request-id, -reviewer-email and -reason are required")
	}
	return withCLIApp(func(ctx context.Context, app *bootstrap.Application, _ config.Config) error {
		reviewer, err := identityinfra.NewUserStore(app.DB).FindByEmail(ctx, normalizeCLIEmail(*reviewerEmail))
		if err != nil {
			return fmt.Errorf("reviewer not found: %w", err)
		}
		if err := app.Apps.RejectRequest(ctx, applicationservice.RejectRequestInput{
			RequestID: *requestID, ReviewerUserID: reviewer.ID(), Reason: *reason,
		}); err != nil {
			return err
		}
		fmt.Printf("application request rejected: request_id=%s\n", *requestID)
		return nil
	})
}

func registerResourceType(args []string) error {
	fs := flag.NewFlagSet("register-resource-type", flag.ContinueOnError)
	appID := fs.String("app-id", "", "application ID (required)")
	key := fs.String("key", "", "resource type key (required)")
	description := fs.String("description", "", "description")
	actorEmail := fs.String("actor-email", "", "operator email")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *appID == "" || *key == "" {
		return fmt.Errorf("-app-id and -key are required")
	}
	return withCLIApp(func(ctx context.Context, app *bootstrap.Application, _ config.Config) error {
		actorID := ""
		if strings.TrimSpace(*actorEmail) != "" {
			actor, err := identityinfra.NewUserStore(app.DB).FindByEmail(ctx, normalizeCLIEmail(*actorEmail))
			if err != nil {
				return fmt.Errorf("actor not found: %w", err)
			}
			actorID = actor.ID()
		}
		resourceType, err := app.Apps.RegisterResourceType(ctx, applicationservice.RegisterResourceTypeInput{
			AppID: *appID, Key: *key, Description: *description, ActorUserID: actorID,
		})
		if err != nil {
			return err
		}
		application, err := app.Apps.FindByID(ctx, *appID)
		if err != nil {
			return err
		}
		fmt.Printf("resource type registered: id=%s key=%s.%s\n", resourceType.ID, application.Slug(), resourceType.Key)
		return nil
	})
}

func registerPermission(args []string) error {
	fs := flag.NewFlagSet("register-permission", flag.ContinueOnError)
	appID := fs.String("app-id", "", "application ID (required)")
	resourceKey := fs.String("resource", "", "registered resource type key (required)")
	action := fs.String("action", "", "permission action (required)")
	description := fs.String("description", "", "description")
	actorEmail := fs.String("actor-email", "", "operator email")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *appID == "" || *resourceKey == "" || *action == "" {
		return fmt.Errorf("-app-id, -resource and -action are required")
	}
	return withCLIApp(func(ctx context.Context, app *bootstrap.Application, _ config.Config) error {
		actorID := ""
		if strings.TrimSpace(*actorEmail) != "" {
			actor, err := identityinfra.NewUserStore(app.DB).FindByEmail(ctx, normalizeCLIEmail(*actorEmail))
			if err != nil {
				return fmt.Errorf("actor not found: %w", err)
			}
			actorID = actor.ID()
		}
		permission, err := app.Apps.RegisterPermission(ctx, applicationservice.RegisterPermissionInput{
			AppID: *appID, ResourceKey: *resourceKey, Action: *action, Description: *description, ActorUserID: actorID,
		})
		if err != nil {
			return err
		}
		fmt.Printf("permission registered: id=%s key=%s\n", permission.ID, permission.PermissionKey)
		return nil
	})
}

func registerSigningKey(args []string) error {
	fs := flag.NewFlagSet("register-signing-key", flag.ContinueOnError)
	kid := fs.String("kid", "", "key id (required)")
	alg := fs.String("alg", "", "RS256 or ES256")
	file := fs.String("file", "", "private key PEM file (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *kid == "" || *file == "" {
		return fmt.Errorf("-kid and -file are required")
	}
	return withCLIApp(func(ctx context.Context, app *bootstrap.Application, _ config.Config) error {
		if app.SigningKeyManager == nil {
			return fmt.Errorf("signing key manager is unavailable (database required)")
		}
		key, err := app.SigningKeyManager.Register(ctx, oauthservice.RegisterSigningKeyInput{KID: *kid, Alg: *alg, KeyRef: *file})
		if err != nil {
			return err
		}
		fmt.Printf("signing key registered: kid=%s alg=%s status=%s\n", key.KID, key.Alg, key.Status)
		return nil
	})
}

func activateSigningKey(args []string) error {
	fs := flag.NewFlagSet("activate-signing-key", flag.ContinueOnError)
	kid := fs.String("kid", "", "key id (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *kid == "" {
		return fmt.Errorf("-kid is required")
	}
	return withCLIApp(func(ctx context.Context, app *bootstrap.Application, _ config.Config) error {
		if app.SigningKeyManager == nil {
			return fmt.Errorf("signing key manager is unavailable (database required)")
		}
		if err := app.SigningKeyManager.Activate(ctx, *kid); err != nil {
			return err
		}
		fmt.Printf("signing key activated: kid=%s\n", *kid)
		return nil
	})
}

func retireSigningKey(args []string) error {
	fs := flag.NewFlagSet("retire-signing-key", flag.ContinueOnError)
	kid := fs.String("kid", "", "key id (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *kid == "" {
		return fmt.Errorf("-kid is required")
	}
	return withCLIApp(func(ctx context.Context, app *bootstrap.Application, _ config.Config) error {
		if app.SigningKeyManager == nil {
			return fmt.Errorf("signing key manager is unavailable (database required)")
		}
		if err := app.SigningKeyManager.Retire(ctx, *kid); err != nil {
			return err
		}
		fmt.Printf("signing key retired: kid=%s\n", *kid)
		return nil
	})
}

func listSigningKeys(args []string) error {
	fs := flag.NewFlagSet("list-signing-keys", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}
	return withCLIApp(func(ctx context.Context, app *bootstrap.Application, _ config.Config) error {
		if app.SigningKeyManager == nil {
			return fmt.Errorf("signing key manager is unavailable (database required)")
		}
		keys, err := app.SigningKeyManager.List(ctx)
		if err != nil {
			return err
		}
		for _, key := range keys {
			fmt.Printf("%s\t%s\t%s\t%s\t%s\t%s\n", key.KID, key.Alg, key.Status, key.KeyRef,
				formatOptionalTime(key.ActivatedAt), formatOptionalTime(key.RetiredAt))
		}
		return nil
	})
}

func formatOptionalTime(value *time.Time) string {
	if value == nil {
		return "-"
	}
	return value.UTC().Format(time.RFC3339)
}

func createAppSecret(args []string) error {
	fs := flag.NewFlagSet("create-app-secret", flag.ContinueOnError)
	appID := fs.String("app-id", "", "application ID (required)")
	actorEmail := fs.String("actor-email", "", "operator email")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *appID == "" {
		return fmt.Errorf("-app-id is required")
	}
	return withCLIApp(func(ctx context.Context, app *bootstrap.Application, _ config.Config) error {
		actorID := ""
		if strings.TrimSpace(*actorEmail) != "" {
			actor, err := identityinfra.NewUserStore(app.DB).FindByEmail(ctx, normalizeCLIEmail(*actorEmail))
			if err != nil {
				return fmt.Errorf("actor not found: %w", err)
			}
			actorID = actor.ID()
		}
		created, err := app.Apps.CreateSecret(ctx, *appID, actorID)
		if err != nil {
			return err
		}
		fmt.Printf("app secret created: app_id=%s secret_id=%s prefix=%s\n", *appID, created.Secret.ID, created.Secret.SecretPrefix)
		fmt.Printf("client_secret=%s\n", created.RawSecret)
		fmt.Println("client_secret is shown once; store it securely and do not commit it")
		return nil
	})
}

func listAppSecrets(args []string) error {
	fs := flag.NewFlagSet("list-app-secrets", flag.ContinueOnError)
	appID := fs.String("app-id", "", "application ID (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *appID == "" {
		return fmt.Errorf("-app-id is required")
	}
	return withCLIApp(func(ctx context.Context, app *bootstrap.Application, _ config.Config) error {
		secrets, err := app.Apps.ListSecrets(ctx, *appID)
		if err != nil {
			return err
		}
		for _, secret := range secrets {
			fmt.Printf("%s\t%s\t%s\t%s\t%s\n", secret.ID, secret.SecretPrefix, secret.Status,
				secret.CreatedAt.UTC().Format(time.RFC3339), formatOptionalTime(secret.RetiredAt))
		}
		return nil
	})
}

func retireAppSecret(args []string) error {
	fs := flag.NewFlagSet("retire-app-secret", flag.ContinueOnError)
	appID := fs.String("app-id", "", "application ID (required)")
	secretID := fs.String("secret-id", "", "secret ID (required)")
	actorEmail := fs.String("actor-email", "", "operator email")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *appID == "" || *secretID == "" {
		return fmt.Errorf("-app-id and -secret-id are required")
	}
	return withCLIApp(func(ctx context.Context, app *bootstrap.Application, _ config.Config) error {
		actorID := ""
		if strings.TrimSpace(*actorEmail) != "" {
			actor, err := identityinfra.NewUserStore(app.DB).FindByEmail(ctx, normalizeCLIEmail(*actorEmail))
			if err != nil {
				return fmt.Errorf("actor not found: %w", err)
			}
			actorID = actor.ID()
		}
		if err := app.Apps.RetireSecret(ctx, *appID, *secretID, actorID); err != nil {
			return err
		}
		fmt.Printf("app secret retired: app_id=%s secret_id=%s\n", *appID, *secretID)
		return nil
	})
}

func revokeAppSecret(args []string) error {
	fs := flag.NewFlagSet("revoke-app-secret", flag.ContinueOnError)
	appID := fs.String("app-id", "", "application ID (required)")
	secretID := fs.String("secret-id", "", "secret ID (required)")
	actorEmail := fs.String("actor-email", "", "operator email")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *appID == "" || *secretID == "" {
		return fmt.Errorf("-app-id and -secret-id are required")
	}
	return withCLIApp(func(ctx context.Context, app *bootstrap.Application, _ config.Config) error {
		actorID := ""
		if strings.TrimSpace(*actorEmail) != "" {
			actor, err := identityinfra.NewUserStore(app.DB).FindByEmail(ctx, normalizeCLIEmail(*actorEmail))
			if err != nil {
				return fmt.Errorf("actor not found: %w", err)
			}
			actorID = actor.ID()
		}
		if err := app.Apps.RevokeSecret(ctx, *appID, *secretID, actorID); err != nil {
			return err
		}
		fmt.Printf("app secret revoked: app_id=%s secret_id=%s\n", *appID, *secretID)
		return nil
	})
}

func splitCSV(value string) []string {
	var result []string
	for _, item := range strings.Split(value, ",") {
		if item = strings.TrimSpace(item); item != "" {
			result = append(result, item)
		}
	}
	return result
}

func printDevLink(cfg config.Config, path, token string) {
	if !strings.EqualFold(cfg.Env, "development") && !strings.EqualFold(cfg.Env, "test") {
		fmt.Fprintln(os.Stderr, "link output is disabled outside development/test")
		return
	}
	fmt.Printf("dev link: %s%s?token=%s\n", strings.TrimRight(cfg.AuthUIBaseURL, "/"), path, url.QueryEscape(token))
}

func normalizeCLIEmail(value string) string {
	return strings.ToLower(strings.TrimSpace(value))
}
