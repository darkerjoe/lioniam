// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: identity/infra/authn/password 本地密码认证驱动
// +----------------------------------------------------------------------
package password

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/darkerjoe/lioniam/identity/authn"
	"github.com/darkerjoe/lioniam/platform/crypto"
)

// Driver implements local password hashing and verification.
type Driver struct{}

func New() *Driver { return &Driver{} }

func (d *Driver) Key() string { return authn.MethodPassword }

func (d *Driver) ValidateConfig(_ authn.Provider) error { return nil }

func (d *Driver) HashSecret(_ context.Context, raw string, _ authn.Provider) (string, error) {
	if err := crypto.ValidatePassword(raw); err != nil {
		return "", fmt.Errorf("%w: %v", authn.ErrInvalidInput, err)
	}
	return crypto.HashPassword(raw)
}

func (d *Driver) VerifySecret(_ context.Context, encoded, raw string, _ authn.Provider) (bool, error) {
	matched, err := crypto.VerifyPassword(encoded, raw)
	if err != nil {
		if strings.TrimSpace(encoded) == "" {
			return false, fmt.Errorf("%w: password credential is not configured", authn.ErrUnavailable)
		}
		return false, fmt.Errorf("%w: %v", authn.ErrInvalidInput, err)
	}
	return matched, nil
}

var _ authn.Driver = (*Driver)(nil)
var _ authn.SecretDriver = (*Driver)(nil)

// ErrNoPassword is returned by callers for accounts without a password
// authenticator; it is intentionally not a driver error sentinel.
var ErrNoPassword = errors.New("password: no password authenticator")
