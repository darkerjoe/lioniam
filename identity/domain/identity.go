// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: 身份上下文实体、状态与仓储端口（M2）
// +----------------------------------------------------------------------
package domain

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// UserStatus 是用户生命周期状态。
type UserStatus string

const (
	UserPending         UserStatus = "pending"
	UserActive          UserStatus = "active"
	UserDisabled        UserStatus = "disabled"
	UserPendingDeletion UserStatus = "pending_deletion"
	UserDeleted         UserStatus = "deleted"
)

// RegistrationStatus 是注册申请状态。
type RegistrationStatus string

const (
	RegistrationPendingEmailVerification  RegistrationStatus = "pending_email_verification"
	RegistrationPendingReview             RegistrationStatus = "pending_review"
	RegistrationApprovedPendingActivation RegistrationStatus = "approved_pending_activation"
	RegistrationCompleted                 RegistrationStatus = "completed"
	RegistrationRejected                  RegistrationStatus = "rejected"
	RegistrationCancelled                 RegistrationStatus = "cancelled"
	RegistrationExpired                   RegistrationStatus = "expired"
)

// TokenPurpose 是一次性令牌用途。
type TokenPurpose string

const (
	TokenEmailVerification      TokenPurpose = "email_verification" // #nosec G101 -- token purpose label, not a credential
	TokenRegistrationActivation TokenPurpose = "registration_activation"
	TokenPasswordReset          TokenPurpose = "password_reset"
)

// TokenSubjectType 是一次性令牌主体类型。
type TokenSubjectType string

const (
	SubjectRegistrationRequest TokenSubjectType = "registration_request"
	SubjectUser                TokenSubjectType = "user"
)

// User 是身份用户。
type User struct {
	ID              string
	Email           string
	EmailVerifiedAt *time.Time
	DisplayName     string
	ProfileClaims   ProfileClaims
	Locale          string
	Timezone        string
	Status          UserStatus
	LastLoginAt     *time.Time
	CreatedAt       time.Time
	UpdatedAt       time.Time
	DisabledAt      *time.Time
	DeletedAt       *time.Time
}

// Credential 是密码凭据。
type Credential struct {
	ID         string
	UserID     string
	Type       string
	SecretHash string
	Status     string
	CreatedAt  time.Time
	UpdatedAt  time.Time
	RevokedAt  *time.Time
}

// Session 是服务端登录会话。
type Session struct {
	ID                string
	TokenHash         string
	UserID            string
	AuthenticatedAt   time.Time
	CreatedAt         time.Time
	LastSeenAt        time.Time
	IdleExpiresAt     time.Time
	AbsoluteExpiresAt time.Time
	RevokedAt         *time.Time
	RevokeReason      string
	IP                string
	UserAgent         string
}

// OneTimeToken 是一次性验证/激活/重置令牌元数据（不包含明文）。
type OneTimeToken struct {
	ID              string
	Purpose         TokenPurpose
	TokenHash       string
	SubjectType     TokenSubjectType
	SubjectID       string
	CreatedByUserID string
	CreatedAt       time.Time
	ExpiresAt       time.Time
	ConsumedAt      *time.Time
	Metadata        []byte
}

// RegistrationRequest 是用户注册申请。
type RegistrationRequest struct {
	ID                string
	Email             string
	DisplayName       string
	RequestedTenantID string
	SourceAppID       string
	Status            RegistrationStatus
	EmailVerifiedAt   *time.Time
	ReviewedByUserID  string
	ReviewedAt        *time.Time
	RejectReason      string
	CreatedUserID     string
	CreatedAt         time.Time
	UpdatedAt         time.Time
	ExpiresAt         *time.Time
}

// Error 是身份上下文的业务错误，带业务码与 HTTP 状态。
type Error struct {
	Code       int
	HTTPStatus int
	Message    string
	Cause      error
}

func (e *Error) Error() string {
	if e.Cause != nil {
		return fmt.Sprintf("[%d] %s: %v", e.Code, e.Message, e.Cause)
	}
	return fmt.Sprintf("[%d] %s", e.Code, e.Message)
}

func (e *Error) Unwrap() error { return e.Cause }

func newError(code, status int, message string) *Error {
	return &Error{Code: code, HTTPStatus: status, Message: message}
}

func newErrorf(code, status int, message string, cause error) *Error {
	return &Error{Code: code, HTTPStatus: status, Message: message, Cause: cause}
}

// 业务错误码（对齐 05-接口契约）。
func ErrInvalidCredentials() *Error {
	return newError(41001, 401, "invalid credentials")
}

func ErrAccountUnavailable() *Error {
	return newError(41002, 403, "account is not available")
}

func ErrSessionInvalid() *Error {
	return newError(41003, 401, "session is invalid or expired")
}

func ErrTokenInvalid() *Error {
	return newError(41004, 400, "token is invalid, expired or already used")
}

func ErrEmailConflict() *Error {
	return newError(41005, 409, "email is already registered or pending")
}

func ErrRateLimited() *Error {
	return newError(42900, 429, "too many attempts")
}

func ErrBadRequest(message string) *Error {
	if message == "" {
		message = "bad request"
	}
	return newError(40000, 400, message)
}

func ErrForbidden(message string) *Error {
	if message == "" {
		message = "forbidden"
	}
	return newError(40300, 403, message)
}

func ErrInternal(cause error) *Error {
	return newErrorf(50000, 500, "internal server error", cause)
}

func ErrUnavailable(message string) *Error {
	if message == "" {
		message = "service unavailable"
	}
	return newError(50300, 503, message)
}

// IsNotFound 用于仓储返回未找到的辅助判断。
var ErrNotFound = errors.New("identity: not found")

// UserRepository 是用户仓储端口。
type UserRepository interface {
	FindByID(ctx context.Context, id string) (User, error)
	FindByEmail(ctx context.Context, email string) (User, error)
	Create(ctx context.Context, user User) error
	Update(ctx context.Context, user User) error
	UpdateLastLogin(ctx context.Context, id string, at time.Time) error
	List(ctx context.Context, query, status string, limit, offset int) ([]User, int64, error)
}

// CredentialRepository 是凭据仓储端口。
type CredentialRepository interface {
	FindByUserID(ctx context.Context, userID, credentialType string) (Credential, error)
	Upsert(ctx context.Context, credential Credential) error
}

// SessionRepository 是会话仓储端口。
type SessionRepository interface {
	Create(ctx context.Context, session Session) error
	FindActiveByTokenHash(ctx context.Context, tokenHash string, now time.Time) (Session, error)
	Touch(ctx context.Context, id string, lastSeen, idleExpiresAt time.Time) error
	Revoke(ctx context.Context, id, reason string, at time.Time) error
	RevokeByUserID(ctx context.Context, userID, reason string, at time.Time) error
}

// TokenRepository 是一次性令牌仓储端口。
type TokenRepository interface {
	Create(ctx context.Context, token OneTimeToken) error
	// Consume 原子消费有效令牌；不存在/用途不符/过期/已消费均返回 ErrTokenInvalid。
	Consume(ctx context.Context, tokenHash string, purpose TokenPurpose, now time.Time) (OneTimeToken, error)
	InvalidateBySubject(ctx context.Context, subjectType TokenSubjectType, subjectID string, purpose TokenPurpose, now time.Time) error
}

// RegistrationRepository 是注册申请仓储端口。
type RegistrationRepository interface {
	Create(ctx context.Context, request RegistrationRequest) error
	FindByID(ctx context.Context, id string) (RegistrationRequest, error)
	FindLatestOpenByEmail(ctx context.Context, email string) (RegistrationRequest, error)
	FindPendingReviewByEmail(ctx context.Context, email string) (RegistrationRequest, error)
	Update(ctx context.Context, request RegistrationRequest) error
	List(ctx context.Context, status, tenantID string, limit, offset int) ([]RegistrationRequest, int64, error)
}
