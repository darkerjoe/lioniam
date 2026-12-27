// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: OAuth signing key lifecycle service tests
// +----------------------------------------------------------------------
package service

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/darkerjoe/lioniam/oauth/domain"
)

type fakeSigningKeyRepo struct {
	keys      []domain.SigningKey
	active    []domain.SigningKey
	createErr error
	activeErr error
	retireErr error
	activate  []string
	retired   []string
}

func (r *fakeSigningKeyRepo) Create(_ context.Context, key domain.SigningKey) error {
	if r.createErr != nil {
		return r.createErr
	}
	r.keys = append(r.keys, key)
	return nil
}

func (r *fakeSigningKeyRepo) FindByKID(_ context.Context, kid string) (domain.SigningKey, error) {
	for _, key := range r.keys {
		if key.KID == kid {
			return key, nil
		}
	}
	return domain.SigningKey{}, domain.ErrSigningKeyNotFound
}

func (r *fakeSigningKeyRepo) List(context.Context) ([]domain.SigningKey, error) {
	return r.keys, nil
}

func (r *fakeSigningKeyRepo) Active(context.Context) ([]domain.SigningKey, error) {
	if r.activeErr != nil {
		return nil, r.activeErr
	}
	return r.active, nil
}

func (r *fakeSigningKeyRepo) Count(context.Context) (int, error) {
	return len(r.keys), nil
}

func (r *fakeSigningKeyRepo) Activate(_ context.Context, kid string, _ time.Time) error {
	r.activate = append(r.activate, kid)
	return nil
}

func (r *fakeSigningKeyRepo) Retire(_ context.Context, kid string, _ time.Time) error {
	if r.retireErr != nil {
		return r.retireErr
	}
	r.retired = append(r.retired, kid)
	return nil
}

func signingKeyTestFile(t *testing.T, bits int) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal RSA key: %v", err)
	}
	path := filepath.Join(t.TempDir(), "signing-key.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write signing key: %v", err)
	}
	return path
}

func TestSigningKeyServiceCoverage(t *testing.T) {
	ctx := context.Background()
	if _, err := NewSigningKeyService(nil); err == nil {
		t.Fatal("nil signing key repository must fail")
	}
	repo := &fakeSigningKeyRepo{}
	service, err := NewSigningKeyService(repo)
	if err != nil {
		t.Fatalf("NewSigningKeyService: %v", err)
	}
	if _, err := service.Register(ctx, RegisterSigningKeyInput{}); err == nil {
		t.Fatal("empty kid and key reference must fail")
	}
	if _, err := service.Register(ctx, RegisterSigningKeyInput{KID: "kid", KeyRef: "missing.pem"}); err == nil {
		t.Fatal("missing key file must fail")
	}
	keyPath := signingKeyTestFile(t, 2048)
	if _, err := service.Register(ctx, RegisterSigningKeyInput{KID: "kid", KeyRef: keyPath, Alg: "ES256"}); err == nil {
		t.Fatal("algorithm mismatch must fail")
	}
	key, err := service.Register(ctx, RegisterSigningKeyInput{KID: " kid-1 ", KeyRef: keyPath, Alg: " rs256 "})
	if err != nil || key.KID != "kid-1" || key.Alg != "RS256" || key.Status != domain.SigningKeyNext ||
		len(key.PublicJWK) == 0 || key.CreatedAt.IsZero() {
		t.Fatalf("Register = %+v, %v", key, err)
	}
	if len(repo.keys) != 1 {
		t.Fatalf("created keys = %d", len(repo.keys))
	}
	repo.createErr = errors.New("create failed")
	if _, err := service.Register(ctx, RegisterSigningKeyInput{KID: "kid-2", KeyRef: keyPath}); err == nil {
		t.Fatal("repository create error must propagate")
	}
	repo.createErr = nil
	if err := service.Activate(ctx, ""); err == nil {
		t.Fatal("empty kid activation must fail")
	}
	if err := service.Activate(ctx, "kid-1"); err != nil || len(repo.activate) != 1 || repo.activate[0] != "kid-1" {
		t.Fatalf("Activate = %+v, %v", repo.activate, err)
	}
	if err := service.Retire(ctx, ""); err == nil {
		t.Fatal("empty kid retirement must fail")
	}
	repo.active = []domain.SigningKey{{KID: "kid-1"}}
	if err := service.Retire(ctx, "kid-1"); err == nil {
		t.Fatal("retiring the last active key must fail")
	}
	repo.active = []domain.SigningKey{{KID: "kid-1"}, {KID: "kid-2"}}
	if err := service.Retire(ctx, "kid-1"); err != nil || len(repo.retired) != 1 || repo.retired[0] != "kid-1" {
		t.Fatalf("Retire = %+v, %v", repo.retired, err)
	}
	repo.activeErr = errors.New("active failed")
	if err := service.Retire(ctx, "kid-1"); err == nil {
		t.Fatal("active listing error must propagate")
	}
	repo.activeErr = nil
	repo.retireErr = errors.New("retire failed")
	if err := service.Retire(ctx, "kid-1"); err == nil {
		t.Fatal("retire error must propagate")
	}
	listed, err := service.List(ctx)
	if err != nil || len(listed) != 1 || listed[0].KID != "kid-1" {
		t.Fatalf("List = %+v, %v", listed, err)
	}
}
