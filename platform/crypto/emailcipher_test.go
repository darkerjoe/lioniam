// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM platform/crypto/emailcipher_test
// +----------------------------------------------------------------------
package crypto

import (
	"strings"
	"testing"
)

func TestEmailCipherRoundTrip(t *testing.T) {
	const key = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="
	cipher, err := NewEmailCipher(key)
	if err != nil {
		t.Fatalf("NewEmailCipher: %v", err)
	}
	const plaintext = "https://iam.example.com/auth/activate?token=secret"
	sealed, err := cipher.SealString(plaintext)
	if err != nil {
		t.Fatalf("SealString: %v", err)
	}
	if strings.Contains(sealed, "secret") {
		t.Fatal("ciphertext contains plaintext")
	}
	opened, err := cipher.OpenString(sealed)
	if err != nil || opened != plaintext {
		t.Fatalf("OpenString = %q, %v", opened, err)
	}
}

func TestEmailCipherRejectsInvalidKey(t *testing.T) {
	if _, err := NewEmailCipher("not-base64"); err == nil {
		t.Fatal("expected invalid key to fail")
	}
	if _, err := LoadEmailCipher("", "production"); err == nil {
		t.Fatal("expected production without key to fail")
	}
}
