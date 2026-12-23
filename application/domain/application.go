// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: 应用、OAuth 客户端与 app_secret 领域模型（M3）
// +----------------------------------------------------------------------
package domain

import (
	"context"
	"errors"
	"time"
)

var (
	ErrNotFound       = errors.New("application: not found")
	ErrSecretNotFound = errors.New("application secret: not found")
	ErrInvalidClient  = errors.New("application: invalid client")
	ErrDisabled       = errors.New("application: disabled")
	ErrAlreadyExists  = errors.New("application: already exists")
	ErrInvalidState   = errors.New("application: invalid state")
	ErrForbidden      = errors.New("application: forbidden")
	ErrSelfReview     = errors.New("application: self review denied")
	ErrInvalidCatalog = errors.New("application: invalid catalog")
)

type Status string

const (
	StatusActive   Status = "active"
	StatusDisabled Status = "disabled"
)

type ClientType string

const (
	ClientConfidential ClientType = "confidential"
	ClientPublic       ClientType = "public"
)

type AuthMethod string

const (
	AuthMethodBasic AuthMethod = "client_secret_basic"
	AuthMethodPost  AuthMethod = "client_secret_post"
	AuthMethodNone  AuthMethod = "none"
)

type SecretStatus string

const (
	SecretActive  SecretStatus = "active"
	SecretRetired SecretStatus = "retired"
	SecretRevoked SecretStatus = "revoked"
)

type Application struct {
	AppID                   string
	Slug                    string
	Name                    string
	Status                  Status
	IsSystem                bool
	ClientType              ClientType
	TokenEndpointAuthMethod AuthMethod
	RequirePKCE             bool
	AllowedGrantTypes       []string
	RedirectURIs            []string
	PostLogoutRedirectURIs  []string
	AllowedScopes           []string
	ClaimPolicy             []byte
	Branding                []byte
	CreatedByUserID         string
	CreatedAt               time.Time
	UpdatedAt               time.Time
}

func (a Application) HasRedirectURI(uri string) bool {
	for _, item := range a.RedirectURIs {
		if item == uri {
			return true
		}
	}
	return false
}

func (a Application) HasPostLogoutRedirectURI(uri string) bool {
	for _, item := range a.PostLogoutRedirectURIs {
		if item == uri {
			return true
		}
	}
	return false
}

func (a Application) HasScope(scope string) bool {
	for _, item := range a.AllowedScopes {
		if item == scope {
			return true
		}
	}
	return false
}

func (a Application) HasGrantType(grant string) bool {
	for _, item := range a.AllowedGrantTypes {
		if item == grant {
			return true
		}
	}
	return false
}

type AppSecret struct {
	ID              string
	AppID           string
	SecretPrefix    string
	SecretHash      string
	Status          SecretStatus
	CreatedAt       time.Time
	ExpiresAt       *time.Time
	RetiredAt       *time.Time
	CreatedByUserID string
}

type Repository interface {
	Create(ctx context.Context, app Application) error
	Update(ctx context.Context, app Application) error
	FindByID(ctx context.Context, appID string) (Application, error)
	FindBySlug(ctx context.Context, slug string) (Application, error)
	List(ctx context.Context, status Status, limit, offset int) ([]Application, error)
	Count(ctx context.Context, status Status) (int64, error)
}

type SecretRepository interface {
	Create(ctx context.Context, secret AppSecret) error
	FindActiveByAppID(ctx context.Context, appID string) ([]AppSecret, error)
	ListByAppID(ctx context.Context, appID string) ([]AppSecret, error)
	FindByID(ctx context.Context, appID, secretID string) (AppSecret, error)
	Retire(ctx context.Context, appID, secretID string, now time.Time) error
	Revoke(ctx context.Context, appID, secretID string, now time.Time) error
}
