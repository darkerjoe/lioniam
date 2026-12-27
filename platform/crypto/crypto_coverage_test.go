// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Signing key metadata, password, and JWT error coverage tests
// +----------------------------------------------------------------------
package crypto

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"strings"
	"testing"

	"github.com/golang-jwt/jwt/v5"
)

func TestPublicJWKKeyTypes(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	rsaJWK, err := PublicJWK(SigningKey{KID: "rsa", Algorithm: "RS256", Public: &rsaKey.PublicKey})
	if err != nil || rsaJWK["kty"] != "RSA" || rsaJWK["n"] == "" || rsaJWK["e"] == "" || rsaJWK["kid"] != "rsa" {
		t.Fatalf("RSA JWK = %+v, %v", rsaJWK, err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate EC key: %v", err)
	}
	ecJWK, err := PublicJWK(SigningKey{KID: "ec", Algorithm: "ES256", Public: &ecKey.PublicKey})
	if err != nil || ecJWK["kty"] != "EC" || ecJWK["crv"] != "P-256" || ecJWK["x"] == "" || ecJWK["y"] == "" {
		t.Fatalf("EC JWK = %+v, %v", ecJWK, err)
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P384 key: %v", err)
	}
	if _, err := PublicJWK(SigningKey{Public: &p384.PublicKey}); err == nil {
		t.Fatal("unsupported EC curve must fail")
	}
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate Ed25519 key: %v", err)
	}
	if _, err := PublicJWK(SigningKey{Public: public}); err == nil {
		t.Fatal("unsupported public key type must fail")
	}
	if _, err := PublicJWK(SigningKey{}); err == nil {
		t.Fatal("missing public key must fail")
	}
	short := padBigInt(rsaKey.N, len(rsaKey.N.Bytes())+2)
	if len(short) != len(rsaKey.N.Bytes())+2 || short[0] != 0 {
		t.Fatalf("padBigInt short = %d bytes", len(short))
	}
	if raw := padBigInt(rsaKey.N, 1); len(raw) == 0 {
		t.Fatal("padBigInt must return raw bytes when already large enough")
	}
}

func TestRandomAndPasswordErrorBranches(t *testing.T) {
	if _, err := RandomBytes(0); err == nil {
		t.Fatal("zero random length must fail")
	}
	if _, err := RandomBytes(-1); err == nil {
		t.Fatal("negative random length must fail")
	}
	raw, err := RandomBytes(8)
	if err != nil || len(raw) != 8 {
		t.Fatalf("RandomBytes = %d, %v", len(raw), err)
	}
	if HashTokenHex("token") != HashTokenHex("token") || HashTokenHex("token") == HashTokenHex("other") {
		t.Fatal("HashTokenHex must be deterministic and differ by input")
	}
	if err := ValidatePassword(strings.Repeat("a", 129)); err == nil {
		t.Fatal("overlong password must fail")
	}
	hash, err := HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if matched, err := VerifyPassword(hash, ""); err != nil || matched {
		t.Fatalf("empty password verify = %v, %v", matched, err)
	}
	for _, encoded := range []string{
		"not-a-hash", "other$1$salt$key", "pbkdf2-sha256$x$salt$key",
		"pbkdf2-sha256$1$bad-salt$key", "pbkdf2-sha256$1$c2FsdA$a2V5",
	} {
		if _, err := VerifyPassword(encoded, "password"); err == nil {
			t.Fatalf("invalid password hash %q must fail", encoded)
		}
	}
}

type cryptoCoverageKeys struct {
	key SigningKey
	err error
}

func (k *cryptoCoverageKeys) Current(context.Context) (SigningKey, error) {
	if k.err != nil {
		return SigningKey{}, k.err
	}
	return k.key, nil
}

func (k *cryptoCoverageKeys) Keys(context.Context) ([]SigningKey, error) {
	return []SigningKey{k.key}, k.err
}

func (k *cryptoCoverageKeys) Find(context.Context, string) (SigningKey, error) {
	return k.key, k.err
}

func TestJWTSignerErrorBranchesAndES256(t *testing.T) {
	if _, err := signingMethod("HS256"); err == nil {
		t.Fatal("unsupported signing algorithm must fail")
	}
	if method, err := signingMethod(" es256 "); err != nil || method != jwt.SigningMethodES256 {
		t.Fatalf("signingMethod(es256) = %v, %v", method, err)
	}
	if _, err := (&JWTSigner{}).Sign(context.Background(), jwt.MapClaims{}); err == nil {
		t.Fatal("unconfigured signer must fail")
	}
	if _, err := NewJWTSigner(&cryptoCoverageKeys{err: errors.New("key provider failed")}).Sign(context.Background(), jwt.MapClaims{}); err == nil {
		t.Fatal("key provider failure must propagate")
	}
	if _, err := NewJWTSigner(&cryptoCoverageKeys{key: SigningKey{Algorithm: "HS256"}}).Sign(context.Background(), jwt.MapClaims{}); err == nil {
		t.Fatal("unsupported key algorithm must fail")
	}
	if _, err := NewJWTSigner(&cryptoCoverageKeys{key: SigningKey{Algorithm: "ES256"}}).Sign(context.Background(), jwt.MapClaims{}); err == nil {
		t.Fatal("missing signer must fail")
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate EC key: %v", err)
	}
	signer := NewJWTSigner(&cryptoCoverageKeys{key: SigningKey{
		KID: "es256", Algorithm: "ES256", Signer: ecKey, Public: &ecKey.PublicKey,
	}})
	token, err := signer.Sign(context.Background(), jwt.MapClaims{"sub": "user-1"})
	if err != nil || token == "" {
		t.Fatalf("ES256 sign = %q, %v", token, err)
	}
	if _, err := (&FileKeyProvider{}).Current(context.Background()); err == nil {
		t.Fatal("file provider without path must fail")
	}
	if _, err := NewFileKeyProvider("missing-key-file.pem", "kid", "RS256").Current(context.Background()); err == nil {
		t.Fatal("missing key file must fail")
	}
}
