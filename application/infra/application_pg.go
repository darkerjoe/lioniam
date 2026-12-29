// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: 应用与 app_secret PostgreSQL 仓储（M3）
// +----------------------------------------------------------------------
package infra

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/darkerjoe/lioniam/application/domain"
	"github.com/darkerjoe/lioniam/platform/database"
	platformdomain "github.com/darkerjoe/lioniam/platform/domain"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type ApplicationStore struct {
	pool *pgxpool.Pool
}

func NewApplicationStore(pool *pgxpool.Pool) *ApplicationStore {
	return &ApplicationStore{pool: pool}
}

func (s *ApplicationStore) Create(ctx context.Context, app domain.Application) error {
	claimPolicy, err := json.Marshal(app.ClaimPolicy())
	if err != nil {
		return fmt.Errorf("application: encode claim policy: %w", err)
	}
	branding, err := json.Marshal(app.Branding())
	if err != nil {
		return fmt.Errorf("application: encode branding: %w", err)
	}
	_, err = database.Conn(ctx, s.pool).Exec(ctx, `INSERT INTO applications (
		app_id, slug, name, status, is_system, client_type, token_endpoint_auth_method,
		allowed_grant_types, redirect_uris, post_logout_redirect_uris, allowed_scopes, allowed_auth_methods,
		require_pkce, claim_policy, branding, created_by_user_id, created_at, updated_at
	) VALUES ($1::uuid, $2, $3, $4, $5, NULLIF($6, ''), NULLIF($7, ''), $8, $9, $10, $11, $12, $13, $14::jsonb, $15::jsonb, NULLIF($16, '')::uuid, $17, $18)`,
		app.AppID(), app.Slug(), app.Name(), app.Status(), app.IsSystem(), string(app.ClientType()), string(app.TokenEndpointAuthMethod()),
		app.AllowedGrantTypes(), app.RedirectURIs(), app.PostLogoutRedirectURIs(), app.AllowedScopes(), app.AllowedAuthMethods(),
		app.RequirePKCE(), string(claimPolicy), string(branding), app.CreatedByUserID(), app.CreatedAt(), app.UpdatedAt())
	if err != nil {
		if isUniqueViolation(err) {
			return platformdomain.Conflict("application", "slug", "application.slug_conflict", "application already exists", domain.ErrAlreadyExists)
		}
		return fmt.Errorf("application: create: %w", err)
	}
	return nil
}

func (s *ApplicationStore) Update(ctx context.Context, app domain.Application) error {
	claimPolicy, err := json.Marshal(app.ClaimPolicy())
	if err != nil {
		return fmt.Errorf("application: encode claim policy: %w", err)
	}
	branding, err := json.Marshal(app.Branding())
	if err != nil {
		return fmt.Errorf("application: encode branding: %w", err)
	}
	tag, err := database.Conn(ctx, s.pool).Exec(ctx, `UPDATE applications SET
		name = $2, status = $3, token_endpoint_auth_method = NULLIF($4, ''),
		allowed_grant_types = $5, redirect_uris = $6, post_logout_redirect_uris = $7,
		allowed_scopes = $8, allowed_auth_methods = $9, require_pkce = $10, claim_policy = $11::jsonb, branding = $12::jsonb, updated_at = $13
		WHERE app_id = $1::uuid`,
		app.AppID(), app.Name(), app.Status(), string(app.TokenEndpointAuthMethod()), app.AllowedGrantTypes(),
		app.RedirectURIs(), app.PostLogoutRedirectURIs(), app.AllowedScopes(), app.AllowedAuthMethods(), app.RequirePKCE(),
		string(claimPolicy), string(branding), app.UpdatedAt())
	if err != nil {
		return fmt.Errorf("application: update: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func (s *ApplicationStore) FindByID(ctx context.Context, appID string) (domain.Application, error) {
	row := database.Conn(ctx, s.pool).QueryRow(ctx, `SELECT app_id::text, slug, name, status, is_system,
		COALESCE(client_type, ''), COALESCE(token_endpoint_auth_method, ''),
		allowed_grant_types, redirect_uris, post_logout_redirect_uris, allowed_scopes, allowed_auth_methods,
		require_pkce, claim_policy, branding, COALESCE(created_by_user_id::text, ''), created_at, updated_at
		FROM applications WHERE app_id = $1::uuid`, appID)
	return scanApplication(row)
}

func (s *ApplicationStore) FindBySlug(ctx context.Context, slug string) (domain.Application, error) {
	row := database.Conn(ctx, s.pool).QueryRow(ctx, `SELECT app_id::text, slug, name, status, is_system,
		COALESCE(client_type, ''), COALESCE(token_endpoint_auth_method, ''),
		allowed_grant_types, redirect_uris, post_logout_redirect_uris, allowed_scopes, allowed_auth_methods,
		require_pkce, claim_policy, branding, COALESCE(created_by_user_id::text, ''), created_at, updated_at
		FROM applications WHERE slug = $1`, slug)
	return scanApplication(row)
}

func (s *ApplicationStore) List(ctx context.Context, status domain.Status, limit, offset int) ([]domain.Application, error) {
	rows, err := database.Conn(ctx, s.pool).Query(ctx, `SELECT app_id::text, slug, name, status, is_system,
		COALESCE(client_type, ''), COALESCE(token_endpoint_auth_method, ''),
		allowed_grant_types, redirect_uris, post_logout_redirect_uris, allowed_scopes, allowed_auth_methods,
		require_pkce, claim_policy, branding, COALESCE(created_by_user_id::text, ''), created_at, updated_at
		FROM applications WHERE ($1 = '' OR status = $1)
		ORDER BY created_at DESC, app_id DESC LIMIT $2 OFFSET $3`, string(status), limit, offset)
	if err != nil {
		return nil, fmt.Errorf("application: list: %w", err)
	}
	defer rows.Close()
	var result []domain.Application
	for rows.Next() {
		app, err := scanApplication(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, app)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("application: rows: %w", err)
	}
	return result, nil
}

func (s *ApplicationStore) Count(ctx context.Context, status domain.Status) (int64, error) {
	var total int64
	if err := database.Conn(ctx, s.pool).QueryRow(ctx, `SELECT COUNT(*) FROM applications
		WHERE ($1 = '' OR status = $1)`, string(status)).Scan(&total); err != nil {
		return 0, fmt.Errorf("application: count: %w", err)
	}
	return total, nil
}

func scanApplication(row pgx.Row) (domain.Application, error) {
	var appID, slug, name, status, clientType, authMethod string
	var isSystem, requirePKCE bool
	var grants, redirects, postLogout, scopes, authMethods []string
	var claimPolicyRaw, brandingRaw []byte
	var createdBy string
	var createdAt, updatedAt time.Time
	err := row.Scan(
		&appID, &slug, &name, &status, &isSystem,
		&clientType, &authMethod,
		&grants, &redirects, &postLogout, &scopes, &authMethods,
		&requirePKCE, &claimPolicyRaw, &brandingRaw, &createdBy, &createdAt, &updatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.Application{}, domain.ErrNotFound
		}
		return domain.Application{}, fmt.Errorf("application: scan: %w", err)
	}
	claimPolicy, err := domain.ParseClaimPolicy(claimPolicyRaw)
	if err != nil {
		return domain.Application{}, fmt.Errorf("application: scan claim policy: %w", err)
	}
	branding, err := domain.ParseBranding(brandingRaw)
	if err != nil {
		return domain.Application{}, fmt.Errorf("application: scan branding: %w", err)
	}
	app, err := domain.NewApplication(domain.NewApplicationParams{
		AppID: appID, Slug: slug, Name: name, Status: domain.Status(status), IsSystem: isSystem,
		ClientType: domain.ClientType(clientType), TokenEndpointAuthMethod: domain.AuthMethod(authMethod),
		RequirePKCE: requirePKCE, AllowedGrantTypes: grants, RedirectURIs: redirects,
		PostLogoutRedirectURIs: postLogout, AllowedScopes: scopes, AllowedAuthMethods: authMethods,
		ClaimPolicy: claimPolicy, Branding: branding, CreatedByUserID: createdBy,
		CreatedAt: createdAt, UpdatedAt: updatedAt,
	})
	if err != nil {
		return domain.Application{}, fmt.Errorf("application: rebuild: %w", err)
	}
	return app, nil
}

type SecretStore struct {
	pool *pgxpool.Pool
}

func NewSecretStore(pool *pgxpool.Pool) *SecretStore {
	return &SecretStore{pool: pool}
}

func (s *SecretStore) Create(ctx context.Context, secret domain.AppSecret) error {
	_, err := database.Conn(ctx, s.pool).Exec(ctx, `INSERT INTO app_secrets (
		id, app_id, secret_prefix, secret_hash, status, created_at, expires_at, retired_at, created_by_user_id
	) VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6, $7, $8, NULLIF($9, '')::uuid)`,
		secret.ID, secret.AppID, secret.SecretPrefix, secret.SecretHash, secret.Status,
		secret.CreatedAt, secret.ExpiresAt, secret.RetiredAt, secret.CreatedByUserID)
	if err != nil {
		return fmt.Errorf("application secret: create: %w", err)
	}
	return nil
}

func (s *SecretStore) ListByAppID(ctx context.Context, appID string) ([]domain.AppSecret, error) {
	rows, err := database.Conn(ctx, s.pool).Query(ctx, secretSelect+` WHERE app_id = $1::uuid ORDER BY created_at DESC, id DESC`, appID)
	if err != nil {
		return nil, fmt.Errorf("application secret: list: %w", err)
	}
	return scanSecrets(rows)
}

func (s *SecretStore) FindByID(ctx context.Context, appID, secretID string) (domain.AppSecret, error) {
	var secret domain.AppSecret
	err := database.Conn(ctx, s.pool).QueryRow(ctx, secretSelect+` WHERE app_id = $1::uuid AND id = $2::uuid`, appID, secretID).Scan(
		&secret.ID, &secret.AppID, &secret.SecretPrefix, &secret.SecretHash, &secret.Status,
		&secret.CreatedAt, &secret.ExpiresAt, &secret.RetiredAt, &secret.CreatedByUserID,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.AppSecret{}, domain.ErrSecretNotFound
		}
		return domain.AppSecret{}, fmt.Errorf("application secret: find: %w", err)
	}
	return secret, nil
}

func (s *SecretStore) Retire(ctx context.Context, appID, secretID string, now time.Time) error {
	tag, err := database.Conn(ctx, s.pool).Exec(ctx, `UPDATE app_secrets SET status = 'retired', retired_at = $3
		WHERE app_id = $1::uuid AND id = $2::uuid AND status = 'active'`, appID, secretID, now)
	if err != nil {
		return fmt.Errorf("application secret: retire: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrSecretNotFound
	}
	return nil
}

func (s *SecretStore) Revoke(ctx context.Context, appID, secretID string, now time.Time) error {
	tag, err := database.Conn(ctx, s.pool).Exec(ctx, `UPDATE app_secrets SET status = 'revoked', retired_at = $3
		WHERE app_id = $1::uuid AND id = $2::uuid AND status IN ('active', 'retired')`, appID, secretID, now)
	if err != nil {
		return fmt.Errorf("application secret: revoke: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrSecretNotFound
	}
	return nil
}

const secretSelect = `SELECT id::text, app_id::text, secret_prefix, secret_hash, status,
	created_at, expires_at, retired_at, COALESCE(created_by_user_id::text, '')
	FROM app_secrets` // #nosec G101 -- SQL projection of secret metadata, not a credential

func scanSecrets(rows pgx.Rows) ([]domain.AppSecret, error) {
	defer rows.Close()
	var result []domain.AppSecret
	for rows.Next() {
		var secret domain.AppSecret
		if err := rows.Scan(&secret.ID, &secret.AppID, &secret.SecretPrefix, &secret.SecretHash, &secret.Status,
			&secret.CreatedAt, &secret.ExpiresAt, &secret.RetiredAt, &secret.CreatedByUserID); err != nil {
			return nil, fmt.Errorf("application secret: scan: %w", err)
		}
		result = append(result, secret)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("application secret: rows: %w", err)
	}
	return result, nil
}

func (s *SecretStore) FindActiveByAppID(ctx context.Context, appID string) ([]domain.AppSecret, error) {
	rows, err := database.Conn(ctx, s.pool).Query(ctx, `SELECT id::text, app_id::text, secret_prefix, secret_hash, status,
		created_at, expires_at, retired_at, COALESCE(created_by_user_id::text, '')
		FROM app_secrets WHERE app_id = $1::uuid AND status = 'active' AND (expires_at IS NULL OR expires_at > now())`, appID)
	if err != nil {
		return nil, fmt.Errorf("application secret: list: %w", err)
	}
	defer rows.Close()
	var result []domain.AppSecret
	for rows.Next() {
		var secret domain.AppSecret
		if err := rows.Scan(&secret.ID, &secret.AppID, &secret.SecretPrefix, &secret.SecretHash, &secret.Status,
			&secret.CreatedAt, &secret.ExpiresAt, &secret.RetiredAt, &secret.CreatedByUserID); err != nil {
			return nil, fmt.Errorf("application secret: scan: %w", err)
		}
		result = append(result, secret)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("application secret: rows: %w", err)
	}
	return result, nil
}
