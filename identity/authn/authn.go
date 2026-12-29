// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: identity/authn 通用认证驱动契约与显式注册表
// +----------------------------------------------------------------------
package authn

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"
)

var (
	ErrInvalidCredentials = errors.New("authn: invalid credentials")
	ErrUnavailable        = errors.New("authn: provider unavailable")
	ErrUnsupported        = errors.New("authn: unsupported authentication flow")
	ErrInvalidInput       = errors.New("authn: invalid input")
)

const (
	MethodPassword = "password"
	MethodSMS      = "sms"
	MethodWeChat   = "wechat"
	MethodEmail    = "email"
	MethodApple    = "apple"
	MethodEID      = "eid"
)

// Driver is the mandatory identity of an authentication provider driver.
// Protocol-specific behavior is exposed through optional capability interfaces.
type Driver interface {
	Key() string
	ValidateConfig(provider Provider) error
}

// Provider is one configured authentication provider instance.
// Config contains only non-secret driver configuration. Secrets are resolved
// by the application and passed separately; they must never be persisted in
// the provider JSON or logs.
type Provider struct {
	ID            string
	Key           string
	Method        string
	Driver        string
	Channel       string
	ApplicationID string
	IdentitySpace string
	Config        json.RawMessage
	Secrets       map[string]string
	Enabled       bool
}

// IdentityAlias is a verified identifier that can resolve an identity.
// Namespace isolates provider-specific identifiers (for example one WeChat
// Open Platform account) from global identifiers such as phone and email.
type IdentityAlias struct {
	Namespace string
	Type      string
	Value     string
}

// VerifiedIdentity is the provider-independent result of a successful proof.
type VerifiedIdentity struct {
	Method      string
	Driver      string
	ProviderID  string
	ProviderKey string
	Channel     string
	Subject     string
	Identifier  string
	Aliases     []IdentityAlias
	Claims      map[string]any
	VerifiedAt  time.Time
}

// SecretDriver handles secret-based verification and enrollment (passwords,
// recovery secrets, and similar credentials).
type SecretDriver interface {
	Driver
	HashSecret(ctx context.Context, raw string, provider Provider) (string, error)
	VerifySecret(ctx context.Context, encoded, raw string, provider Provider) (bool, error)
}

// OTPDriver delivers a one-time code. The service owns generation, hashing,
// expiry, attempts, and rate limiting; the driver only knows how to send.
type OTPDriver interface {
	Driver
	SendOTP(ctx context.Context, req OTPRequest) error
}

// RedirectDriver starts an interactive external authorization flow.
type RedirectDriver interface {
	Driver
	AuthorizationURL(ctx context.Context, req RedirectRequest) (string, error)
}

// CodeExchangeDriver verifies a provider code obtained by the client
// (for example wx.login in a mini program or the WeChat SDK in an app).
type CodeExchangeDriver interface {
	Driver
	ExchangeCode(ctx context.Context, req CodeExchangeRequest) (VerifiedIdentity, error)
}

// AssertionDriver verifies a signed assertion from a trusted provider.
type AssertionDriver interface {
	Driver
	VerifyAssertion(ctx context.Context, req AssertionRequest) (VerifiedIdentity, error)
}

type OTPRequest struct {
	Provider Provider
	Phone    string
	Code     string
}

type RedirectRequest struct {
	Provider    Provider
	RedirectURI string
	State       string
	Scope       string
}

type CodeExchangeRequest struct {
	Provider    Provider
	Code        string
	RedirectURI string
}

type AssertionRequest struct {
	Provider Provider
	Token    string
	Audience string
	Nonce    string
}

// Registry is an explicit, concurrency-safe driver registry. Drivers are
// registered by bootstrap assembly; there is intentionally no init() magic or
// Go plugin loading.
type Registry struct {
	mu      sync.RWMutex
	drivers map[string]Driver
}

func NewRegistry() *Registry {
	return &Registry{drivers: make(map[string]Driver)}
}

func (r *Registry) Register(driver Driver) error {
	if driver == nil {
		return fmt.Errorf("authn: nil driver")
	}
	key := driver.Key()
	if key == "" {
		return fmt.Errorf("authn: driver key is required")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.drivers == nil {
		r.drivers = make(map[string]Driver)
	}
	if _, exists := r.drivers[key]; exists {
		return fmt.Errorf("authn: driver %q already registered", key)
	}
	r.drivers[key] = driver
	return nil
}

func (r *Registry) Get(key string) (Driver, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	driver, ok := r.drivers[key]
	return driver, ok
}

func (r *Registry) Keys() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	keys := make([]string, 0, len(r.drivers))
	for key := range r.drivers {
		keys = append(keys, key)
	}
	return keys
}
