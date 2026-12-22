// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: 注册申请 PostgreSQL 仓储
// +----------------------------------------------------------------------
package infra

import (
	"context"
	"errors"
	"fmt"

	"github.com/darkerjoe/lioniam/identity/domain"
	"github.com/darkerjoe/lioniam/platform/database"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// RegistrationStore 实现 RegistrationRepository。
type RegistrationStore struct {
	pool *pgxpool.Pool
}

// NewRegistrationStore 创建注册申请仓储。
func NewRegistrationStore(pool *pgxpool.Pool) *RegistrationStore {
	return &RegistrationStore{pool: pool}
}

const registrationColumns = `id::text, email, display_name, COALESCE(requested_tenant_id::text, ''),
	COALESCE(source_app_id::text, ''), status, email_verified_at, COALESCE(reviewed_by_user_id::text, ''),
	reviewed_at, COALESCE(reject_reason, ''), COALESCE(created_user_id::text, ''), created_at, updated_at, expires_at`

func scanRegistration(row pgx.Row) (domain.RegistrationRequest, error) {
	var request domain.RegistrationRequest
	err := row.Scan(
		&request.ID, &request.Email, &request.DisplayName, &request.RequestedTenantID,
		&request.SourceAppID, &request.Status, &request.EmailVerifiedAt, &request.ReviewedByUserID,
		&request.ReviewedAt, &request.RejectReason, &request.CreatedUserID, &request.CreatedAt,
		&request.UpdatedAt, &request.ExpiresAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.RegistrationRequest{}, domain.ErrNotFound
		}
		return domain.RegistrationRequest{}, fmt.Errorf("identity registration: scan: %w", err)
	}
	return request, nil
}

// Create 写入注册申请。
func (s *RegistrationStore) Create(ctx context.Context, request domain.RegistrationRequest) error {
	_, err := database.Conn(ctx, s.pool).Exec(ctx, `INSERT INTO user_registration_requests (
		id, email, display_name, requested_tenant_id, source_app_id, status, email_verified_at,
		reviewed_by_user_id, reviewed_at, reject_reason, created_user_id, created_at, updated_at, expires_at
	) VALUES ($1::uuid, $2, $3, NULLIF($4, '')::uuid, NULLIF($5, '')::uuid, $6, $7, NULLIF($8, '')::uuid, $9, $10, NULLIF($11, '')::uuid, $12, $13, $14)`,
		request.ID, request.Email, request.DisplayName, request.RequestedTenantID, request.SourceAppID,
		request.Status, request.EmailVerifiedAt, request.ReviewedByUserID, request.ReviewedAt,
		nullString(request.RejectReason), request.CreatedUserID, request.CreatedAt, request.UpdatedAt, request.ExpiresAt)
	if err != nil {
		return fmt.Errorf("identity registration: create: %w", err)
	}
	return nil
}

func (s *RegistrationStore) List(ctx context.Context, status string, tenantID string, limit, offset int) ([]domain.RegistrationRequest, int64, error) {
	where := `WHERE ($1 = '' OR status = $1)`
	args := []any{status}
	if tenantID != "" {
		args = append(args, tenantID)
		where += fmt.Sprintf(` AND requested_tenant_id = $%d::uuid`, len(args))
	}
	var total int64
	if err := database.Conn(ctx, s.pool).QueryRow(ctx, `SELECT COUNT(*) FROM user_registration_requests `+where, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("identity registration: count: %w", err)
	}
	args = append(args, limit, offset)
	rows, err := database.Conn(ctx, s.pool).Query(ctx, `SELECT `+registrationColumns+` FROM user_registration_requests `+
		where+fmt.Sprintf(` ORDER BY created_at DESC, id DESC LIMIT $%d OFFSET $%d`, len(args)-1, len(args)), args...)
	if err != nil {
		return nil, 0, fmt.Errorf("identity registration: list: %w", err)
	}
	defer rows.Close()
	var result []domain.RegistrationRequest
	for rows.Next() {
		request, err := scanRegistration(rows)
		if err != nil {
			return nil, 0, err
		}
		result = append(result, request)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("identity registration: rows: %w", err)
	}
	return result, total, nil
}

// FindByID 按 ID 查询注册申请。
func (s *RegistrationStore) FindByID(ctx context.Context, id string) (domain.RegistrationRequest, error) {
	row := database.Conn(ctx, s.pool).QueryRow(ctx, `SELECT `+registrationColumns+` FROM user_registration_requests WHERE id = $1::uuid`, id)
	return scanRegistration(row)
}

// FindLatestOpenByEmail 查找邮箱最新未关闭申请。
func (s *RegistrationStore) FindLatestOpenByEmail(ctx context.Context, email string) (domain.RegistrationRequest, error) {
	row := database.Conn(ctx, s.pool).QueryRow(ctx, `SELECT `+registrationColumns+` FROM user_registration_requests
		WHERE email = $1 AND status IN ('pending_email_verification', 'pending_review', 'approved_pending_activation')
		ORDER BY created_at DESC LIMIT 1`, email)
	return scanRegistration(row)
}

// FindPendingReviewByEmail 查找邮箱待审核的注册申请。
func (s *RegistrationStore) FindPendingReviewByEmail(ctx context.Context, email string) (domain.RegistrationRequest, error) {
	row := database.Conn(ctx, s.pool).QueryRow(ctx, `SELECT `+registrationColumns+` FROM user_registration_requests
		WHERE email = $1 AND status = 'pending_review' ORDER BY created_at DESC LIMIT 1`, email)
	return scanRegistration(row)
}

// Update 更新注册申请可变字段。
func (s *RegistrationStore) Update(ctx context.Context, request domain.RegistrationRequest) error {
	_, err := database.Conn(ctx, s.pool).Exec(ctx, `UPDATE user_registration_requests SET
		email = $2, display_name = $3, requested_tenant_id = NULLIF($4, '')::uuid, source_app_id = NULLIF($5, '')::uuid,
		status = $6, email_verified_at = $7, reviewed_by_user_id = NULLIF($8, '')::uuid, reviewed_at = $9,
		reject_reason = $10, created_user_id = NULLIF($11, '')::uuid, updated_at = $12, expires_at = $13
		WHERE id = $1::uuid`,
		request.ID, request.Email, request.DisplayName, request.RequestedTenantID, request.SourceAppID,
		request.Status, request.EmailVerifiedAt, request.ReviewedByUserID, request.ReviewedAt,
		nullString(request.RejectReason), request.CreatedUserID, request.UpdatedAt, request.ExpiresAt)
	if err != nil {
		return fmt.Errorf("identity registration: update: %w", err)
	}
	return nil
}
