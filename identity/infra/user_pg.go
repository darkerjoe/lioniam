// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: 用户 PostgreSQL 仓储
// +----------------------------------------------------------------------
package infra

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/darkerjoe/lioniam/identity/domain"
	"github.com/darkerjoe/lioniam/platform/database"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// UserStore 实现 UserRepository。
type UserStore struct {
	pool *pgxpool.Pool
}

// NewUserStore 创建用户仓储。
func NewUserStore(pool *pgxpool.Pool) *UserStore {
	return &UserStore{pool: pool}
}

const userColumns = `id::text, COALESCE(email, ''), email_verified_at, display_name, COALESCE(profile_claims, '{}'::jsonb)::text, COALESCE(locale, ''), COALESCE(timezone, ''), status, last_login_at, created_at, updated_at, disabled_at, deleted_at`

func scanUser(row pgx.Row) (domain.User, error) {
	var id, email, displayName, locale, timezone, status string
	var emailVerifiedAt, lastLoginAt, disabledAt, deletedAt *time.Time
	var profileClaimsRaw []byte
	var createdAt, updatedAt time.Time
	err := row.Scan(
		&id, &email, &emailVerifiedAt, &displayName, &profileClaimsRaw, &locale, &timezone, &status,
		&lastLoginAt, &createdAt, &updatedAt, &disabledAt, &deletedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.User{}, domain.ErrNotFound
		}
		return domain.User{}, fmt.Errorf("identity user: scan: %w", err)
	}
	profileClaims, err := domain.ParseProfileClaims(profileClaimsRaw)
	if err != nil {
		return domain.User{}, fmt.Errorf("identity user: scan profile claims: %w", err)
	}
	user, err := domain.NewUser(domain.NewUserParams{
		ID: id, Email: email, EmailVerifiedAt: emailVerifiedAt, DisplayName: displayName,
		ProfileClaims: profileClaims, Locale: locale, Timezone: timezone, Status: domain.UserStatus(status),
		LastLoginAt: lastLoginAt, CreatedAt: createdAt, UpdatedAt: updatedAt,
		DisabledAt: disabledAt, DeletedAt: deletedAt,
	})
	if err != nil {
		return domain.User{}, fmt.Errorf("identity user: rebuild: %w", err)
	}
	return user, nil
}

// FindByID 按 ID 查询用户。
func (s *UserStore) FindByID(ctx context.Context, id string) (domain.User, error) {
	row := database.Conn(ctx, s.pool).QueryRow(ctx, `SELECT `+userColumns+` FROM users WHERE id = $1::uuid`, id)
	return scanUser(row)
}

// FindByEmail 按规范化邮箱查询用户。
func (s *UserStore) FindByEmail(ctx context.Context, email string) (domain.User, error) {
	row := database.Conn(ctx, s.pool).QueryRow(ctx, `SELECT `+userColumns+` FROM users WHERE email = $1`, email)
	return scanUser(row)
}

func (s *UserStore) List(ctx context.Context, query, status string, limit, offset int) ([]domain.User, int64, error) {
	where := `WHERE ($1 = '' OR email ILIKE '%' || $1 || '%' OR display_name ILIKE '%' || $1 || '%')
		AND ($2 = '' OR status = $2)`
	var total int64
	if err := database.Conn(ctx, s.pool).QueryRow(ctx, `SELECT COUNT(*) FROM users `+where, query, status).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("identity user: count: %w", err)
	}
	rows, err := database.Conn(ctx, s.pool).Query(ctx, `SELECT `+userColumns+` FROM users `+where+`
		ORDER BY created_at DESC, id DESC LIMIT $3 OFFSET $4`, query, status, limit, offset)
	if err != nil {
		return nil, 0, fmt.Errorf("identity user: list: %w", err)
	}
	defer rows.Close()
	var result []domain.User
	for rows.Next() {
		user, err := scanUser(rows)
		if err != nil {
			return nil, 0, err
		}
		result = append(result, user)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("identity user: rows: %w", err)
	}
	return result, total, nil
}

// Create 创建用户。
func (s *UserStore) Create(ctx context.Context, user domain.User) error {
	profileClaims, err := json.Marshal(user.ProfileClaims())
	if err != nil {
		return fmt.Errorf("identity user: encode profile claims: %w", err)
	}
	_, err = database.Conn(ctx, s.pool).Exec(ctx, `INSERT INTO users (
		id, email, email_verified_at, display_name, locale, timezone, status,
		last_login_at, created_at, updated_at, disabled_at, deleted_at, profile_claims
	) VALUES ($1::uuid, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13::jsonb)`,
		user.ID(), nullString(user.Email()), user.EmailVerifiedAt(), user.DisplayName(), nullString(user.Locale()), nullString(user.Timezone()),
		user.Status(), user.LastLoginAt(), user.CreatedAt(), user.UpdatedAt(), user.DisabledAt(), user.DeletedAt(),
		string(profileClaims))
	if err != nil {
		if isUniqueViolation(err) {
			return domain.ErrEmailConflict()
		}
		return fmt.Errorf("identity user: create: %w", err)
	}
	return nil
}

// Update 更新用户可变字段。
func (s *UserStore) Update(ctx context.Context, user domain.User) error {
	profileClaims, err := json.Marshal(user.ProfileClaims())
	if err != nil {
		return fmt.Errorf("identity user: encode profile claims: %w", err)
	}
	_, err = database.Conn(ctx, s.pool).Exec(ctx, `UPDATE users SET
		email = $2, email_verified_at = $3, display_name = $4, locale = $5, timezone = $6,
		status = $7, last_login_at = $8, updated_at = $9, disabled_at = $10, deleted_at = $11,
		profile_claims = $12::jsonb
		WHERE id = $1::uuid`,
		user.ID(), nullString(user.Email()), user.EmailVerifiedAt(), user.DisplayName(), nullString(user.Locale()), nullString(user.Timezone()),
		user.Status(), user.LastLoginAt(), user.UpdatedAt(), user.DisabledAt(), user.DeletedAt(),
		string(profileClaims))
	if err != nil {
		if isUniqueViolation(err) {
			return domain.ErrEmailConflict()
		}
		return fmt.Errorf("identity user: update: %w", err)
	}
	return nil
}

// UpdateLastLogin 更新最近登录时间。
func (s *UserStore) UpdateLastLogin(ctx context.Context, id string, at time.Time) error {
	_, err := database.Conn(ctx, s.pool).Exec(ctx, `UPDATE users SET last_login_at = $2, updated_at = $2 WHERE id = $1::uuid`, id, at)
	if err != nil {
		return fmt.Errorf("identity user: update last login: %w", err)
	}
	return nil
}

func nullString(value string) any {
	if value == "" {
		return nil
	}
	return value
}

func nullJSON(value []byte) any {
	if len(value) == 0 {
		return nil
	}
	return value
}
