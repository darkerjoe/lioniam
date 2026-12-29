// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: bootstrap provider secret resolver tests
// +----------------------------------------------------------------------
package bootstrap

import (
	"context"
	"testing"
)

func TestEnvSecretResolver(t *testing.T) {
	t.Setenv("LIONIAM_TEST_PROVIDER_SECRET", "secret-value")
	values, err := (envSecretResolver{}).Resolve(context.Background(), []byte(`{"app_secret":"LIONIAM_TEST_PROVIDER_SECRET"}`))
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if values["app_secret"] != "secret-value" {
		t.Fatalf("values = %+v", values)
	}
	if _, err := (envSecretResolver{}).Resolve(context.Background(), []byte(`{"missing":"LIONIAM_TEST_MISSING_SECRET"}`)); err == nil {
		t.Fatal("missing secret must fail")
	}
	if _, err := (envSecretResolver{}).Resolve(context.Background(), []byte(`{`)); err == nil {
		t.Fatal("invalid JSON must fail")
	}
	if values, err := (envSecretResolver{}).Resolve(context.Background(), nil); err != nil || len(values) != 0 {
		t.Fatalf("empty refs = %+v err=%v", values, err)
	}
}
