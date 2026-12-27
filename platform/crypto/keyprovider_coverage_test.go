// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: File key provider key enumeration and lookup tests
// +----------------------------------------------------------------------
package crypto

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

func writeCryptoTestKey(t *testing.T, blockType string, der []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "key.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der}), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	return path
}

func TestFileKeyProviderKeysFindAndDefaultAlgorithm(t *testing.T) {
	ctx := context.Background()
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	rsaDER, err := x509.MarshalPKCS8PrivateKey(rsaKey)
	if err != nil {
		t.Fatalf("marshal RSA key: %v", err)
	}
	provider := NewFileKeyProvider(writeCryptoTestKey(t, "PRIVATE KEY", rsaDER), "", "")
	key, err := provider.Current(ctx)
	if err != nil || key.Algorithm != "RS256" || key.KID != "v1" {
		t.Fatalf("default RSA key = %+v, %v", key, err)
	}
	if cached, err := provider.Current(ctx); err != nil || cached.KID != key.KID {
		t.Fatalf("cached RSA key = %+v, %v", cached, err)
	}
	keys, err := provider.Keys(ctx)
	if err != nil || len(keys) != 1 || keys[0].KID != key.KID {
		t.Fatalf("Keys = %+v, %v", keys, err)
	}
	if found, err := provider.Find(ctx, key.KID); err != nil || found.KID != key.KID {
		t.Fatalf("Find = %+v, %v", found, err)
	}
	if _, err := provider.Find(ctx, "missing-kid"); err == nil {
		t.Fatal("unknown kid must fail")
	}
	if _, err := provider.Find(ctx, ""); err == nil {
		t.Fatal("empty kid must fail")
	}

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate EC key: %v", err)
	}
	ecDER, err := x509.MarshalECPrivateKey(ecKey)
	if err != nil {
		t.Fatalf("marshal EC key: %v", err)
	}
	ecProvider := NewFileKeyProvider(writeCryptoTestKey(t, "EC PRIVATE KEY", ecDER), "ec-key", "")
	if ecInfo, err := ecProvider.Current(ctx); err != nil || ecInfo.Algorithm != "ES256" || ecInfo.KID != "ec-key" {
		t.Fatalf("default EC key = %+v, %v", ecInfo, err)
	}
	missing := NewFileKeyProvider(filepath.Join(t.TempDir(), "missing.pem"), "kid", "RS256")
	if _, err := missing.Keys(ctx); err == nil {
		t.Fatal("missing key file Keys must fail")
	}
	if _, err := missing.Find(ctx, "kid"); err == nil {
		t.Fatal("missing key file Find must fail")
	}
	if defaultAlgorithm(nil) != "" {
		t.Fatal("unsupported signer default algorithm must be empty")
	}
}
