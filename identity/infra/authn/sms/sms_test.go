// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: identity/infra/authn/sms 驱动测试
// +----------------------------------------------------------------------
package sms

import (
	"context"
	"errors"
	"testing"

	"github.com/darkerjoe/lioniam/identity/authn"
)

type fakeSender struct {
	phone string
	code  string
	err   error
}

func (s *fakeSender) Send(_ context.Context, _ authn.Provider, phone, code string) error {
	s.phone, s.code = phone, code
	return s.err
}

func TestSMSDriver(t *testing.T) {
	if _, err := New(nil); err == nil {
		t.Fatal("nil sender must fail")
	}
	sender := &fakeSender{}
	driver, err := New(sender)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if driver.Key() != authn.MethodSMS || driver.ValidateConfig(authn.Provider{}) != nil {
		t.Fatal("sms driver metadata is invalid")
	}
	if NewHTTPSender(nil) == nil {
		t.Fatal("http sender must provide a default client")
	}
	if err := driver.SendOTP(context.Background(), authn.OTPRequest{Phone: "+8613800138000", Code: "123456"}); err != nil {
		t.Fatalf("SendOTP: %v", err)
	}
	if sender.phone != "+8613800138000" || sender.code != "123456" {
		t.Fatalf("sender = %+v", sender)
	}
	if err := driver.SendOTP(context.Background(), authn.OTPRequest{}); !errors.Is(err, authn.ErrInvalidInput) {
		t.Fatalf("empty request err = %v", err)
	}
	sender.err = errors.New("provider down")
	if err := driver.SendOTP(context.Background(), authn.OTPRequest{Phone: "1", Code: "2"}); !errors.Is(err, authn.ErrUnavailable) {
		t.Fatalf("provider error = %v", err)
	}
}
