// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: identity/authn 注册表测试
// +----------------------------------------------------------------------
package authn

import (
	"context"
	"testing"
)

type registryTestDriver struct{ key string }

func (d registryTestDriver) Key() string                   { return d.key }
func (d registryTestDriver) ValidateConfig(Provider) error { return nil }

func TestRegistryExplicitRegistration(t *testing.T) {
	registry := NewRegistry()
	if err := registry.Register(registryTestDriver{key: "test"}); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if _, ok := registry.Get("test"); !ok {
		t.Fatal("registered driver was not found")
	}
	if err := registry.Register(registryTestDriver{key: "test"}); err == nil {
		t.Fatal("duplicate registration must fail")
	}
	if err := registry.Register(nil); err == nil {
		t.Fatal("nil driver must fail")
	}
	keys := registry.Keys()
	if len(keys) != 1 || keys[0] != "test" {
		t.Fatalf("Keys = %v", keys)
	}
}

func TestCapabilityInterfaces(t *testing.T) {
	if _, ok := any(registryTestDriver{key: "test"}).(SecretDriver); ok {
		t.Fatal("registry test driver must not satisfy SecretDriver")
	}
	if _, ok := any(registryTestDriver{key: "test"}).(RedirectDriver); ok {
		t.Fatal("registry test driver must not satisfy RedirectDriver")
	}
	_ = context.Background()
}
