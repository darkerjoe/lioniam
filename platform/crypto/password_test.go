// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM platform/crypto/password_test
// +----------------------------------------------------------------------
package crypto

import "testing"

func TestPasswordHashRoundTrip(t *testing.T) {
	encoded, err := hashPassword("correct horse battery staple", 1000)
	if err != nil {
		t.Fatalf("hashPassword: %v", err)
	}
	ok, err := VerifyPassword(encoded, "correct horse battery staple")
	if err != nil || !ok {
		t.Fatalf("VerifyPassword = %v, %v", ok, err)
	}
	ok, err = VerifyPassword(encoded, "wrong password")
	if err != nil || ok {
		t.Fatalf("wrong password VerifyPassword = %v, %v", ok, err)
	}
}

func TestValidatePasswordPolicy(t *testing.T) {
	if err := ValidatePassword("short"); err == nil {
		t.Fatal("short password should be rejected")
	}
	if err := ValidatePassword("a sufficiently long password"); err != nil {
		t.Fatalf("valid password rejected: %v", err)
	}
}
