// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: 应用接入申请 PostgreSQL 仓储（M3）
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
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type RequestStore struct {
	pool *pgxpool.Pool
}

func NewRequestStore(pool *pgxpool.Pool) *RequestStore {
	return &RequestStore{pool: pool}
}

func (s *RequestStore) Create(ctx context.Context, request domain.ApplicationRequest) error {
	catalog, err := json.Marshal(request.PermissionCatalog())
	if err != nil {
		return fmt.Errorf("application request: encode permission catalog: %w", err)
	}
	_, err = database.Conn(ctx, s.pool).Exec(ctx, `INSERT INTO application_requests (
		id, applicant_user_id, name, slug, redirect_uris, post_logout_redirect_uris,
		allowed_grant_types, allowed_scopes, permission_catalog, status,
		reviewer_user_id, reviewed_at, reject_reason, created_app_id, created_at, updated_at
	) VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6, $7, $8, $9::jsonb, $10,
		NULLIF($11, '')::uuid, $12, NULLIF($13, ''), NULLIF($14, '')::uuid, $15, $16)`,
		request.ID(), request.ApplicantUserID(), request.Name(), request.Slug(), request.RedirectURIs(),
		request.PostLogoutRedirectURIs(), request.AllowedGrantTypes(), request.AllowedScopes(), string(catalog),
		request.Status(), request.ReviewerUserID(), request.ReviewedAt(), request.RejectReason(),
		request.CreatedAppID(), request.CreatedAt(), request.UpdatedAt())
	if err != nil {
		return fmt.Errorf("application request: create: %w", err)
	}
	return nil
}

func (s *RequestStore) FindByID(ctx context.Context, requestID string) (domain.ApplicationRequest, error) {
	return scanRequest(database.Conn(ctx, s.pool).QueryRow(ctx, requestSelect+` WHERE id = $1::uuid`, requestID))
}

func (s *RequestStore) FindByIDForUpdate(ctx context.Context, requestID string) (domain.ApplicationRequest, error) {
	return scanRequest(database.Conn(ctx, s.pool).QueryRow(ctx, requestSelect+` WHERE id = $1::uuid FOR UPDATE`, requestID))
}

func (s *RequestStore) Update(ctx context.Context, request domain.ApplicationRequest) error {
	tag, err := database.Conn(ctx, s.pool).Exec(ctx, `UPDATE application_requests SET
		status = $2, reviewer_user_id = NULLIF($3, '')::uuid, reviewed_at = $4,
		reject_reason = NULLIF($5, ''), created_app_id = NULLIF($6, '')::uuid, updated_at = $7
		WHERE id = $1::uuid`,
		request.ID(), request.Status(), request.ReviewerUserID(), request.ReviewedAt(),
		request.RejectReason(), request.CreatedAppID(), request.UpdatedAt())
	if err != nil {
		return fmt.Errorf("application request: update: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrRequestNotFound
	}
	return nil
}

func (s *RequestStore) List(ctx context.Context, status domain.RequestStatus, limit, offset int) ([]domain.ApplicationRequest, error) {
	rows, err := database.Conn(ctx, s.pool).Query(ctx, requestSelect+`
		WHERE ($1 = '' OR status = $1) ORDER BY created_at DESC, id DESC LIMIT $2 OFFSET $3`,
		string(status), limit, offset)
	if err != nil {
		return nil, fmt.Errorf("application request: list: %w", err)
	}
	defer rows.Close()
	var result []domain.ApplicationRequest
	for rows.Next() {
		request, err := scanRequest(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, request)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("application request: rows: %w", err)
	}
	return result, nil
}

func (s *RequestStore) Count(ctx context.Context, status domain.RequestStatus) (int64, error) {
	var total int64
	if err := database.Conn(ctx, s.pool).QueryRow(ctx, `SELECT COUNT(*) FROM application_requests
		WHERE ($1 = '' OR status = $1)`, string(status)).Scan(&total); err != nil {
		return 0, fmt.Errorf("application request: count: %w", err)
	}
	return total, nil
}

const requestSelect = `SELECT id::text, applicant_user_id::text, name, slug, redirect_uris,
	post_logout_redirect_uris, allowed_grant_types, allowed_scopes,
	COALESCE(permission_catalog, '{}'::jsonb), status, COALESCE(reviewer_user_id::text, ''),
	reviewed_at, COALESCE(reject_reason, ''), COALESCE(created_app_id::text, ''), created_at, updated_at
	FROM application_requests`

type requestScanner interface {
	Scan(dest ...any) error
}

func scanRequest(row requestScanner) (domain.ApplicationRequest, error) {
	var id, applicantUserID, name, slug, status, reviewerUserID, rejectReason, createdAppID string
	var redirectURIs, postLogoutRedirectURIs, allowedGrantTypes, allowedScopes []string
	var catalogRaw []byte
	var reviewedAt *time.Time
	var createdAt, updatedAt time.Time
	err := row.Scan(
		&id, &applicantUserID, &name, &slug, &redirectURIs,
		&postLogoutRedirectURIs, &allowedGrantTypes, &allowedScopes,
		&catalogRaw, &status, &reviewerUserID, &reviewedAt,
		&rejectReason, &createdAppID, &createdAt, &updatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.ApplicationRequest{}, domain.ErrRequestNotFound
		}
		return domain.ApplicationRequest{}, fmt.Errorf("application request: scan: %w", err)
	}
	catalog, err := domain.ParseCatalogDraft(catalogRaw)
	if err != nil {
		return domain.ApplicationRequest{}, fmt.Errorf("application request: scan permission catalog: %w", err)
	}
	request, err := domain.NewApplicationRequest(domain.NewApplicationRequestParams{
		ID: id, ApplicantUserID: applicantUserID, Name: name, Slug: slug,
		RedirectURIs: redirectURIs, PostLogoutRedirectURIs: postLogoutRedirectURIs,
		AllowedGrantTypes: allowedGrantTypes, AllowedScopes: allowedScopes, PermissionCatalog: catalog,
		Status: domain.RequestStatus(status), ReviewerUserID: reviewerUserID, ReviewedAt: reviewedAt,
		RejectReason: rejectReason, CreatedAppID: createdAppID, CreatedAt: createdAt, UpdatedAt: updatedAt,
	})
	if err != nil {
		return domain.ApplicationRequest{}, fmt.Errorf("application request: rebuild: %w", err)
	}
	return request, nil
}
