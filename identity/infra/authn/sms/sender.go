// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: identity/infra/authn/sms 可替换发送函数
// +----------------------------------------------------------------------
package sms

import (
	"context"

	"github.com/darkerjoe/lioniam/identity/authn"
)

// SendFunc adapts a function to the SMS Sender interface. It is useful for
// concrete provider transports and for local/test composition.
type SendFunc func(ctx context.Context, provider authn.Provider, phone, code string) error

func (f SendFunc) Send(ctx context.Context, provider authn.Provider, phone, code string) error {
	return f(ctx, provider, phone, code)
}

// Unavailable is a fail-closed sender used until a real provider transport is
// configured.
func Unavailable() Sender {
	return SendFunc(func(context.Context, authn.Provider, string, string) error {
		return authn.ErrUnavailable
	})
}
