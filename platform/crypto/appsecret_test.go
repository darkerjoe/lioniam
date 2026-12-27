// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM platform/crypto/appsecret_test
// +----------------------------------------------------------------------
package crypto

import "testing"

func TestAppSecretHashVerify(t *testing.T) {
	secret, prefix, err := GenerateAppSecret()
	if err != nil {
		t.Fatalf("GenerateAppSecret: %v", err)
	}
	if len(secret) < 32 || prefix == "" {
		t.Fatalf("unexpected secret/prefix lengths: %d %q", len(secret), prefix)
	}
	hash := HashAppSecret(secret, "pepper")
	if !VerifyAppSecret(secret, hash, "pepper") {
		t.Fatal("expected secret to verify")
	}
	if VerifyAppSecret(secret, hash, "other") {
		t.Fatal("expected different pepper to fail")
	}
}
