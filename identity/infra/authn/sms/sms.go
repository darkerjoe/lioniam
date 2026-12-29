// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: identity/infra/authn/sms 短信验证码发送驱动
// +----------------------------------------------------------------------
package sms

import (
	"context"
	"fmt"

	"github.com/darkerjoe/lioniam/identity/authn"
)

// Sender is the provider transport used to deliver an SMS code.
type Sender interface {
	Send(ctx context.Context, provider authn.Provider, phone, code string) error
}

// Driver delivers OTP codes through an injected sender. Code generation,
// hashing, expiry, attempts and throttling remain in the auth service.
type Driver struct {
	sender Sender
}

func New(sender Sender) (*Driver, error) {
	if sender == nil {
		return nil, fmt.Errorf("sms: sender is required")
	}
	return &Driver{sender: sender}, nil
}

func (d *Driver) Key() string { return authn.MethodSMS }

func (d *Driver) ValidateConfig(_ authn.Provider) error { return nil }

func (d *Driver) SendOTP(ctx context.Context, req authn.OTPRequest) error {
	if d.sender == nil {
		return fmt.Errorf("%w: sms sender is unavailable", authn.ErrUnavailable)
	}
	if req.Phone == "" || req.Code == "" {
		return fmt.Errorf("%w: phone and code are required", authn.ErrInvalidInput)
	}
	if err := d.sender.Send(ctx, req.Provider, req.Phone, req.Code); err != nil {
		return fmt.Errorf("%w: %v", authn.ErrUnavailable, err)
	}
	return nil
}

var _ authn.Driver = (*Driver)(nil)
var _ authn.OTPDriver = (*Driver)(nil)
