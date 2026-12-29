// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: identity/infra/authn/password 驱动测试
// +----------------------------------------------------------------------
package password

import (
	"context"
	"errors"
	"testing"

	"github.com/darkerjoe/lioniam/identity/authn"
)

func TestPasswordDriver(t *testing.T) {
	driver := New()
	encoded, err := driver.HashSecret(context.Background(), "correct horse battery staple", authn.Provider{})
	if err != nil {
		t.Fatalf("HashSecret: %v", err)
	}
	matched, err := driver.VerifySecret(context.Background(), encoded, "correct horse battery staple", authn.Provider{})
	if err != nil || !matched {
		t.Fatalf("VerifySecret matched=%v err=%v", matched, err)
	}
	matched, err = driver.VerifySecret(context.Background(), encoded, "wrong", authn.Provider{})
	if err != nil || matched {
		t.Fatalf("wrong password matched=%v err=%v", matched, err)
	}
	if _, err := driver.HashSecret(context.Background(), "short", authn.Provider{}); err == nil {
		t.Fatal("weak password must be rejected")
	}
	if _, err := driver.VerifySecret(context.Background(), "not-a-hash", "anything", authn.Provider{}); !errors.Is(err, authn.ErrInvalidInput) {
		t.Fatalf("malformed hash err = %v", err)
	}
	if _, err := driver.VerifySecret(context.Background(), "", "anything", authn.Provider{}); !errors.Is(err, authn.ErrUnavailable) {
		t.Fatalf("empty hash err = %v", err)
	}
}
