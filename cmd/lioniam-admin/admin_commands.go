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
		if err := authzinfra.NewPlatformAdminStore(app.DB).Grant(ctx, user.ID, ""); err != nil {
			return err
		}
		fmt.Printf("platform admin ready: user_id=%s email=%s\n", user.ID, user.Email)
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
		fmt.Printf("tenant ready: id=%s slug=%s\n", tenant.ID, tenant.Slug)
		if role, err := app.Authz.FindRoleByCode(ctx, tenant.ID, "tenant_admin"); err == nil {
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
		ok, err := authzinfra.NewPlatformAdminStore(app.DB).IsPlatformAdmin(ctx, reviewer.ID)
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
			RequestID: id, ReviewerUserID: reviewer.ID,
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
		ok, err := authzinfra.NewPlatformAdminStore(app.DB).IsPlatformAdmin(ctx, reviewer.ID)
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
		if err := app.Auth.RejectRegistration(ctx, id, reviewer.ID, *reason); err != nil {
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
			invitedByID = user.ID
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
	redirectURIs := fs.String("redirect-uris", "", "comma-separated redirect URIs")
	postLogoutURIs := fs.String("post-logout-uris", "", "comma-separated post logout redirect URIs")
	grantTypes := fs.String("grant-types", "authorization_code,refresh_token", "comma-separated grant types")
	scopes := fs.String("scopes", "openid,profile,email", "comma-separated allowed scopes")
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
			createdByID = user.ID
		}
		created, secret, err := app.Apps.Create(ctx, applicationservice.CreateInput{
			Name: *name, Slug: *slug, ClientType: ct, TokenEndpointAuthMethod: method,
			AllowedGrantTypes: splitCSV(*grantTypes), RedirectURIs: splitCSV(*redirectURIs),
			PostLogoutRedirectURIs: splitCSV(*postLogoutURIs), AllowedScopes: splitCSV(*scopes),
			Branding: []byte(*branding), CreatedByUserID: createdByID,
		})
		if err != nil {
			return err
		}
		fmt.Printf("application ready: client_id=%s app_id=%s slug=%s\n", created.AppID, created.AppID, created.Slug)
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
		if existing, err := app.Apps.FindBySlug(ctx, "iam-admin"); err == nil {
			if _, err := app.Apps.UpdateClient(ctx, applicationservice.UpdateClientInput{
				AppID: existing.AppID, Name: "LionIAM Admin",
				AllowedGrantTypes: []string{"authorization_code"}, RedirectURIs: []string{*redirectURI},
				PostLogoutRedirectURIs: []string{*postLogoutURI},
				AllowedScopes:          []string{"openid", "profile", "iam.runtime", "iam.admin"},
				Branding:               []byte(`{"display_name":"LionIAM Admin"}`),
			}); err != nil {
				return err
			}
			fmt.Printf("iam-admin client ready: client_id=%s app_id=%s\n", existing.AppID, existing.AppID)
			fmt.Printf("VITE_IAM_ADMIN_CLIENT_ID=%s\n", existing.AppID)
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
			Branding:               []byte(`{"display_name":"LionIAM Admin"}`),
		})
		if err != nil {
			return err
		}
		fmt.Printf("iam-admin client ready: client_id=%s app_id=%s\n", created.AppID, created.AppID)
		fmt.Printf("VITE_IAM_ADMIN_CLIENT_ID=%s\n", created.AppID)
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
