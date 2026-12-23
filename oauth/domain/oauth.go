// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: OAuth2/OIDC 授权请求、授权码与刷新令牌领域模型（M3）
// +----------------------------------------------------------------------
package domain

import (
	"context"
	"errors"
	"time"
)

var (
	ErrAuthorizeRequestNotFound = errors.New("oauth: authorize request not found")
	ErrCodeNotFound             = errors.New("oauth: authorization code not found")
	ErrCodeReused               = errors.New("oauth: authorization code reused")
	ErrRefreshTokenNotFound     = errors.New("oauth: refresh token not found")
)

type AuthorizeStatus string

const (
	AuthorizePendingLogin         AuthorizeStatus = "pending_login"
	AuthorizePendingAuthorization AuthorizeStatus = "pending_authorization"
	AuthorizeCompleted            AuthorizeStatus = "completed"
	AuthorizeFailed               AuthorizeStatus = "failed"
	AuthorizeExpired              AuthorizeStatus = "expired"
)

type AuthorizeRequest struct {
	ID                  string
	AppID               string
	RedirectURI         string
	Scope               string
	State               string
	Nonce               string
	Claims              string
	CodeChallenge       string
	CodeChallengeMethod string
	UserID              string
	SessionID           string
	Status              AuthorizeStatus
	ErrorCode           string
	CreatedAt           time.Time
	ExpiresAt           time.Time
	CompletedAt         *time.Time
}

type AuthorizeRequestRepository interface {
	Create(ctx context.Context, request AuthorizeRequest) error
	FindByID(ctx context.Context, id string) (AuthorizeRequest, error)
	Update(ctx context.Context, request AuthorizeRequest) error
}

type AuthorizationCode struct {
	ID                  string
	CodeHash            string
	AppID               string
	UserID              string
	SessionID           string
	RedirectURI         string
	Scope               string
	CodeChallenge       string
	CodeChallengeMethod string
	Nonce               string
	Claims              string
	AuthTime            time.Time
	CreatedAt           time.Time
	ExpiresAt           time.Time
	ConsumedAt          *time.Time
	ReusedAt            *time.Time
}

type AuthorizationCodeRepository interface {
	Create(ctx context.Context, code AuthorizationCode) error
	Consume(ctx context.Context, codeHash string, now time.Time) (AuthorizationCode, error)
	IsReused(ctx context.Context, codeID string) (bool, error)
	Claims(ctx context.Context, codeID string) (string, error)
}

type RefreshToken struct {
	ID           string
	TokenHash    string
	FamilyID     string
	AppID        string
	UserID       string
	SessionID    string
	CodeID       string
	Scope        string
	AuthTime     time.Time
	CreatedAt    time.Time
	ExpiresAt    time.Time
	RotatedAt    *time.Time
	ReplacedByID string
	RevokedAt    *time.Time
	RevokeReason string
}

type RefreshTokenRepository interface {
	Create(ctx context.Context, token RefreshToken) error
	FindByHash(ctx context.Context, tokenHash string) (RefreshToken, error)
	Rotate(ctx context.Context, oldID, newID string, now time.Time) error
	RevokeFamily(ctx context.Context, familyID, reason string, now time.Time) error
	RevokeBySessionID(ctx context.Context, sessionID, reason string, now time.Time) error
	RevokeByCodeID(ctx context.Context, codeID, reason string, now time.Time) error
}
