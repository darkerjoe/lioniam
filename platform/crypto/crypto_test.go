// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM platform/crypto/crypto_test
// +----------------------------------------------------------------------
package crypto

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/golang-jwt/jwt/v5"
)

func TestPKCEChallengeS256KnownVector(t *testing.T) {
	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	want := "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	if got := PKCEChallengeS256(verifier); got != want {
		t.Fatalf("challenge = %q, want %q", got, want)
	}
}

func TestRandomTokenAndHash(t *testing.T) {
	token, err := RandomToken()
	if err != nil {
		t.Fatalf("RandomToken: %v", err)
	}
	if token == "" {
		t.Fatal("empty token")
	}
	if HashToken(token) == token {
		t.Fatal("HashToken must not return the plaintext token")
	}
	if HashToken(token) != HashToken(token) {
		t.Fatal("HashToken must be deterministic")
	}
}

func TestFileKeyProviderAndJWTSigner(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	path := filepath.Join(t.TempDir(), "signing-key.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}

	provider := NewFileKeyProvider(path, "kid-test", "RS256")
	keyInfo, err := provider.Current(context.Background())
	if err != nil {
		t.Fatalf("Current: %v", err)
	}
	if keyInfo.KID != "kid-test" || keyInfo.Algorithm != "RS256" {
		t.Fatalf("unexpected key info: %+v", keyInfo)
	}

	signer := NewJWTSigner(provider)
	signed, err := signer.Sign(context.Background(), jwt.MapClaims{"sub": "user-1", "aud": "lioniam-api"})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	parsed, err := jwt.Parse(signed, func(token *jwt.Token) (any, error) {
		if token.Method != jwt.SigningMethodRS256 {
			t.Fatalf("unexpected signing method %s", token.Method.Alg())
		}
		return &key.PublicKey, nil
	})
	if err != nil {
		t.Fatalf("parse signed token: %v", err)
	}
	if !parsed.Valid {
		t.Fatal("signed token is not valid")
	}
	claims, ok := parsed.Claims.(jwt.MapClaims)
	if !ok || claims["sub"] != "user-1" {
		t.Fatalf("unexpected claims: %v", parsed.Claims)
	}
	if parsed.Header["kid"] != "kid-test" {
		t.Fatalf("kid = %v", parsed.Header["kid"])
	}
}
