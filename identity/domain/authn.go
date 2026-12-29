// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: identity/domain 通用认证实体与仓储端口
// +----------------------------------------------------------------------
package domain

import (
	"context"
	"errors"
	"time"
)

// ErrAuthnConflict reports a duplicate verified identity key or authenticator.
var ErrAuthnConflict = errors.New("identity: authentication conflict")

const (
	AuthenticatorActive  = "active"
	AuthenticatorRevoked = "revoked"
)

// Authenticator is one login proof attached to a user. It is deliberately
// provider-neutral; provider-specific details live in Metadata.
type Authenticator struct {
	ID         string
	UserID     string
	Method     string
	Driver     string
	ProviderID string
	Subject    string
	Identifier string
	SecretHash string
	VerifiedAt *time.Time
	Status     string
	Metadata   []byte
	CreatedAt  time.Time
	UpdatedAt  time.Time
	LastUsedAt *time.Time
}

// IdentityAlias is a verified unique identity key. Namespace isolates
// provider identities such as WeChat OpenID and UnionID.
type IdentityAlias struct {
	ID              string
	UserID          string
	AuthenticatorID string
	Namespace       string
	AliasType       string
	AliasValue      string
	VerifiedAt      time.Time
	CreatedAt       time.Time
	UpdatedAt       time.Time
}

// AuthChallenge is short-lived authentication state: OTP hashes, provider
// state, login handoff tickets, and similar single-use proofs.
type AuthChallenge struct {
	ID            string
	Purpose       string
	Method        string
	Driver        string
	ProviderID    string
	ApplicationID string
	RequestID     string
	UserID        string
	Identifier    string
	ChallengeHash string
	Attempts      int
	MaxAttempts   int
	ExpiresAt     time.Time
	ConsumedAt    *time.Time
	Metadata      []byte
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

// AuthProvider is one configured upstream authentication provider. Config and
// SecretRefs are JSON; secret values are never stored in Config.
type AuthProvider struct {
	ID            string
	Key           string
	Method        string
	Driver        string
	Channel       string
	ApplicationID string
	IdentitySpace string
	Config        []byte
	SecretRefs    []byte
	Enabled       bool
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

type AuthenticatorRepository interface {
	Create(ctx context.Context, authenticator Authenticator) error
	Update(ctx context.Context, authenticator Authenticator) error
	FindByID(ctx context.Context, id string) (Authenticator, error)
	FindByUserID(ctx context.Context, userID string) ([]Authenticator, error)
	Revoke(ctx context.Context, id, reason string, now time.Time) error
}

type IdentityAliasRepository interface {
	Create(ctx context.Context, alias IdentityAlias) error
	FindByKey(ctx context.Context, namespace, aliasType, value string) (IdentityAlias, error)
	FindByUserID(ctx context.Context, userID string) ([]IdentityAlias, error)
	Delete(ctx context.Context, id string) error
}

type AuthChallengeRepository interface {
	Create(ctx context.Context, challenge AuthChallenge) error
	Update(ctx context.Context, challenge AuthChallenge) error
	FindByID(ctx context.Context, id string) (AuthChallenge, error)
	Consume(ctx context.Context, id string, now time.Time) error
}

type AuthProviderRepository interface {
	Create(ctx context.Context, provider AuthProvider) error
	Update(ctx context.Context, provider AuthProvider) error
	FindByID(ctx context.Context, id string) (AuthProvider, error)
	FindByKey(ctx context.Context, key string) (AuthProvider, error)
	List(ctx context.Context, applicationID, method string) ([]AuthProvider, error)
	ListEnabled(ctx context.Context, applicationID, method string) ([]AuthProvider, error)
}
