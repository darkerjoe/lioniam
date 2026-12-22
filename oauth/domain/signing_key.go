// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: 令牌签名密钥元数据（M3）
// +----------------------------------------------------------------------
package domain

import (
	"context"
	"errors"
	"time"
)

var (
	ErrSigningKeyNotFound    = errors.New("oauth signing key: not found")
	ErrSigningKeyExists      = errors.New("oauth signing key: already exists")
	ErrSigningKeyUnavailable = errors.New("oauth signing key: unavailable")
)

type SigningKeyStatus string

const (
	SigningKeyNext    SigningKeyStatus = "next"
	SigningKeyActive  SigningKeyStatus = "active"
	SigningKeyRetired SigningKeyStatus = "retired"
)

type SigningKey struct {
	ID          string
	KID         string
	Alg         string
	KeyRef      string
	PublicJWK   []byte
	Status      SigningKeyStatus
	CreatedAt   time.Time
	ActivatedAt *time.Time
	RetiredAt   *time.Time
}

type SigningKeyRepository interface {
	Create(ctx context.Context, key SigningKey) error
	FindByKID(ctx context.Context, kid string) (SigningKey, error)
	List(ctx context.Context) ([]SigningKey, error)
	Active(ctx context.Context) ([]SigningKey, error)
	Count(ctx context.Context) (int, error)
	Activate(ctx context.Context, kid string, now time.Time) error
	Retire(ctx context.Context, kid string, now time.Time) error
}
