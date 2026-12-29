// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: identity/service allowed method policy tests
// +----------------------------------------------------------------------
package service

import (
	"context"
	"errors"
	"testing"
	"time"
)

type methodPolicyStub struct {
	methods []string
	err     error
}

func (m methodPolicyStub) AllowedAuthMethods(context.Context, string) ([]string, error) {
	return m.methods, m.err
}

func TestListMethodsPolicy(t *testing.T) {
	svc := &AuthenticationService{opts: AuthenticationOptions{}}
	methods, err := svc.ListMethods(context.Background(), "app-1")
	if err != nil || len(methods) != 1 || methods[0] != "password" {
		t.Fatalf("nil policy methods = %+v err=%v", methods, err)
	}
	svc.opts.Methods = methodPolicyStub{methods: []string{"sms", "wechat"}}
	methods, err = svc.ListMethods(context.Background(), "app-1")
	if err != nil || len(methods) != 2 || methods[0] != "sms" {
		t.Fatalf("configured methods = %+v err=%v", methods, err)
	}
	svc.opts.Methods = methodPolicyStub{methods: []string{}}
	methods, err = svc.ListMethods(context.Background(), "app-1")
	if err != nil || len(methods) != 1 || methods[0] != "password" {
		t.Fatalf("empty policy methods = %+v err=%v", methods, err)
	}
	svc.opts.Methods = methodPolicyStub{err: errors.New("policy failed")}
	if _, err := svc.ListMethods(context.Background(), "app-1"); err == nil {
		t.Fatal("policy error must fail")
	}
}

func TestAuthenticationThrottleWithoutStore(t *testing.T) {
	svc := &AuthenticationService{}
	now := time.Now()
	if err := svc.checkThrottle(context.Background(), []string{"key"}, now); err != nil {
		t.Fatalf("checkThrottle without store: %v", err)
	}
	if err := svc.recordThrottle(context.Background(), []string{"key"}, now); err != nil {
		t.Fatalf("recordThrottle without store: %v", err)
	}
	if err := svc.recordResetThrottle(context.Background(), []string{"key"}, now); err != nil {
		t.Fatalf("recordResetThrottle without store: %v", err)
	}
}
