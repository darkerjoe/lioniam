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
	"strings"
	"time"
	"unicode/utf8"

	"github.com/darkerjoe/liongo/ddd/domain/event"
	platformdomain "github.com/darkerjoe/lioniam/platform/domain"
	"github.com/google/uuid"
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

// User 是身份用户聚合根。字段保持私有，生命周期转换通过方法完成。
type User struct {
	id              string
	email           string
	emailVerifiedAt *time.Time
	displayName     string
	profileClaims   ProfileClaims
	locale          string
	timezone        string
	status          UserStatus
	lastLoginAt     *time.Time
	createdAt       time.Time
	updatedAt       time.Time
	disabledAt      *time.Time
	deletedAt       *time.Time
	events          []event.Event
}

type NewUserParams struct {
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

type UserProfileUpdate struct {
	DisplayName   *string
	Locale        *string
	Timezone      *string
	ProfileClaims *ProfileClaims
	UpdatedAt     time.Time
}

func NewUser(params NewUserParams) (User, error) {
	user := User{
		id:            strings.TrimSpace(params.ID),
		email:         strings.TrimSpace(params.Email),
		displayName:   strings.TrimSpace(params.DisplayName),
		profileClaims: params.ProfileClaims,
		locale:        strings.TrimSpace(params.Locale),
		timezone:      strings.TrimSpace(params.Timezone),
		status:        params.Status,
		createdAt:     params.CreatedAt,
		updatedAt:     params.UpdatedAt,
	}
	user.emailVerifiedAt = copyTimePointer(params.EmailVerifiedAt)
	user.lastLoginAt = copyTimePointer(params.LastLoginAt)
	user.disabledAt = copyTimePointer(params.DisabledAt)
	user.deletedAt = copyTimePointer(params.DeletedAt)
	if err := user.validate(); err != nil {
		return User{}, err
	}
	return user, nil
}

func copyTimePointer(value *time.Time) *time.Time {
	if value == nil {
		return nil
	}
	copied := *value
	return &copied
}

func (u User) validate() error {
	if _, err := uuid.Parse(u.id); err != nil {
		return platformdomain.Validation("id", "identity.user.id.invalid", "user id must be a UUID")
	}
	if u.email != "" && !strings.Contains(u.email, "@") {
		return platformdomain.Validation("email", "identity.user.email.invalid", "user email is invalid")
	}
	if count := utf8.RuneCountInString(u.displayName); count < 1 || count > 100 {
		return platformdomain.Validation("display_name", "identity.user.display_name.invalid", "display name must be 1-100 characters")
	}
	if err := u.profileClaims.Validate(); err != nil {
		return err
	}
	switch u.status {
	case UserPending, UserActive, UserDisabled, UserPendingDeletion, UserDeleted:
	default:
		return platformdomain.Validation("status", "identity.user.status.invalid", "invalid user status")
	}
	if u.createdAt.IsZero() || u.updatedAt.IsZero() {
		return platformdomain.Validation("created_at", "identity.user.timestamp.required", "user timestamps are required")
	}
	if u.updatedAt.Before(u.createdAt) {
		return platformdomain.Validation("updated_at", "identity.user.timestamp.invalid", "updated_at must not be before created_at")
	}
	return nil
}

func (u User) UpdateProfile(input UserProfileUpdate) (User, error) {
	updated := u
	if input.DisplayName != nil {
		updated.displayName = strings.TrimSpace(*input.DisplayName)
	}
	if input.Locale != nil {
		updated.locale = strings.TrimSpace(*input.Locale)
	}
	if input.Timezone != nil {
		updated.timezone = strings.TrimSpace(*input.Timezone)
	}
	if input.ProfileClaims != nil {
		updated.profileClaims = *input.ProfileClaims
	}
	updated.updatedAt = input.UpdatedAt
	if err := updated.validate(); err != nil {
		return User{}, err
	}
	return updated.withEvent(UserProfileUpdated{userEventBase{
		data: newUserEventData(updated, input.UpdatedAt), occurredOn: input.UpdatedAt,
	}}), nil
}

func (u User) Disable(now time.Time) (User, error) {
	if u.status == UserPendingDeletion || u.status == UserDeleted {
		return User{}, platformdomain.InvalidState("user", "identity.user.invalid_state", "user cannot be disabled in the current status", nil)
	}
	if u.status != UserActive && u.status != UserPending {
		return User{}, platformdomain.InvalidState("user", "identity.user.invalid_state", "user cannot be disabled", nil)
	}
	updated := u
	updated.status = UserDisabled
	updated.disabledAt = copyTimePointer(&now)
	updated.updatedAt = now
	if err := updated.validate(); err != nil {
		return User{}, err
	}
	return updated.withEvent(UserDisabledEvent{userEventBase{
		data: newUserEventData(updated, now), occurredOn: now,
	}}), nil
}

func (u User) Enable(now time.Time) (User, error) {
	if u.status == UserPendingDeletion || u.status == UserDeleted {
		return User{}, platformdomain.InvalidState("user", "identity.user.invalid_state", "user cannot be enabled in the current status", nil)
	}
	if u.status != UserDisabled {
		return User{}, platformdomain.InvalidState("user", "identity.user.invalid_state", "user is not disabled", nil)
	}
	updated := u
	updated.status = UserActive
	updated.disabledAt = nil
	updated.updatedAt = now
	if err := updated.validate(); err != nil {
		return User{}, err
	}
	return updated.withEvent(UserEnabled{userEventBase{
		data: newUserEventData(updated, now), occurredOn: now,
	}}), nil
}

func (u User) RequestDeletion(now time.Time) (User, error) {
	if u.status == UserPendingDeletion || u.status == UserDeleted {
		return User{}, platformdomain.InvalidState("user", "identity.user.invalid_state", "user is already pending deletion", nil)
	}
	updated := u
	updated.status = UserPendingDeletion
	updated.disabledAt = copyTimePointer(&now)
	updated.updatedAt = now
	if err := updated.validate(); err != nil {
		return User{}, err
	}
	return updated.withEvent(UserDeletionRequested{userEventBase{
		data: newUserEventData(updated, now), occurredOn: now,
	}}), nil
}

func (u User) Activate(now time.Time) (User, error) {
	if u.status != UserPending {
		return User{}, platformdomain.InvalidState("user", "identity.user.invalid_state", "user is not pending activation", nil)
	}
	updated := u
	updated.status = UserActive
	if updated.emailVerifiedAt == nil {
		updated.emailVerifiedAt = copyTimePointer(&now)
	}
	updated.updatedAt = now
	if err := updated.validate(); err != nil {
		return User{}, err
	}
	return updated.withEvent(UserActivated{userEventBase{
		data: newUserEventData(updated, now), occurredOn: now,
	}}), nil
}

// RecordCreated 记录用户创建事件。构造函数同时用于仓储重建，因此创建事件由创建用例显式记录。
func (u User) RecordCreated(occurredOn time.Time) User {
	if occurredOn.IsZero() {
		occurredOn = u.updatedAt
	}
	return u.withEvent(UserCreated{userEventBase{
		data: newUserEventData(u, occurredOn), occurredOn: occurredOn,
	}})
}

// Events 返回聚合已记录的领域事件副本。
func (u User) Events() []event.Event {
	return platformdomain.CloneSlice(u.events)
}

// ClearEvents 返回清空事件后的聚合副本。
func (u User) ClearEvents() User {
	u.events = nil
	return u
}

func (u User) withEvent(domainEvent event.Event) User {
	events := make([]event.Event, len(u.events), len(u.events)+1)
	copy(events, u.events)
	u.events = append(events, domainEvent)
	return u
}

func (u User) MarkPasswordChanged(now time.Time) (User, error) {
	updated := u
	updated.updatedAt = now
	if err := updated.validate(); err != nil {
		return User{}, err
	}
	return updated, nil
}

func (u User) RecordLogin(now time.Time) (User, error) {
	updated := u
	updated.lastLoginAt = copyTimePointer(&now)
	updated.updatedAt = now
	if err := updated.validate(); err != nil {
		return User{}, err
	}
	return updated, nil
}

func (u User) ID() string                   { return u.id }
func (u User) Email() string                { return u.email }
func (u User) DisplayName() string          { return u.displayName }
func (u User) ProfileClaims() ProfileClaims { return u.profileClaims }
func (u User) Locale() string               { return u.locale }
func (u User) Timezone() string             { return u.timezone }
func (u User) Status() UserStatus           { return u.status }
func (u User) CreatedAt() time.Time         { return u.createdAt }
func (u User) UpdatedAt() time.Time         { return u.updatedAt }
func (u User) EmailVerifiedAt() *time.Time  { return copyTimePointer(u.emailVerifiedAt) }
func (u User) LastLoginAt() *time.Time      { return copyTimePointer(u.lastLoginAt) }
func (u User) DisabledAt() *time.Time       { return copyTimePointer(u.disabledAt) }
func (u User) DeletedAt() *time.Time        { return copyTimePointer(u.deletedAt) }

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
	AuthMethod        string
	AuthProvider      string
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

// Error 复用平台结构化错误模型，同时保留身份上下文的历史业务码与 HTTP 状态。
type Error = platformdomain.Error

// NewError 创建带数字业务码和 HTTP 状态的身份错误。
func NewError(code, status int, message string) *Error {
	kind := platformdomain.KindInternal
	switch status {
	case 400:
		kind = platformdomain.KindValidation
	case 401:
		kind = platformdomain.KindUnauthenticated
	case 403:
		kind = platformdomain.KindForbidden
	case 404:
		kind = platformdomain.KindNotFound
	case 409:
		kind = platformdomain.KindConflict
	case 429:
		kind = platformdomain.KindRateLimited
	}
	return &Error{
		Kind: kind, Code: fmt.Sprintf("identity.%d", code), HTTPStatus: status,
		BusinessCode: code, Message: message,
	}
}

func newError(code, status int, message string) *Error {
	return NewError(code, status, message)
}

func newErrorf(code, status int, message string, cause error) *Error {
	err := NewError(code, status, message)
	err.Cause = cause
	return err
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

// IsNotFound 用于仓储返回未找到的辅助判断；同时携带统一的 404 业务语义。
var ErrNotFound = &platformdomain.Error{
	Kind: platformdomain.KindNotFound, Code: "identity.not_found", Message: "资源不存在",
	BusinessCode: 40400, HTTPStatus: 404, Cause: errors.New("identity: not found"),
}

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
