// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: 签名密钥登记、激活与退役用例（M3）
// +----------------------------------------------------------------------
package service

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/darkerjoe/lioniam/oauth/domain"
	"github.com/darkerjoe/lioniam/platform/clock"
	"github.com/darkerjoe/lioniam/platform/crypto"
	"github.com/darkerjoe/lioniam/platform/ids"
)

type SigningKeyService struct {
	repo  domain.SigningKeyRepository
	clock clock.Clock
}

func NewSigningKeyService(repo domain.SigningKeyRepository) (*SigningKeyService, error) {
	if repo == nil {
		return nil, fmt.Errorf("oauth signing key service: repository is required")
	}
	return &SigningKeyService{repo: repo, clock: clock.System{}}, nil
}

type RegisterSigningKeyInput struct {
	KID    string
	Alg    string
	KeyRef string
}

func (s *SigningKeyService) Register(ctx context.Context, input RegisterSigningKeyInput) (domain.SigningKey, error) {
	kid := strings.TrimSpace(input.KID)
	keyRef := strings.TrimSpace(input.KeyRef)
	alg := strings.ToUpper(strings.TrimSpace(input.Alg))
	if kid == "" || keyRef == "" {
		return domain.SigningKey{}, fmt.Errorf("kid and key file are required")
	}
	provider := crypto.NewFileKeyProvider(keyRef, kid, alg)
	loaded, err := provider.Current(ctx)
	if err != nil {
		return domain.SigningKey{}, err
	}
	jwk, err := crypto.PublicJWK(loaded)
	if err != nil {
		return domain.SigningKey{}, err
	}
	jwkBytes, err := json.Marshal(jwk)
	if err != nil {
		return domain.SigningKey{}, err
	}
	id, err := ids.New()
	if err != nil {
		return domain.SigningKey{}, err
	}
	key := domain.SigningKey{
		ID: id, KID: kid, Alg: loaded.Algorithm, KeyRef: keyRef, PublicJWK: jwkBytes,
		Status: domain.SigningKeyNext, CreatedAt: s.clock.Now().UTC(),
	}
	if err := s.repo.Create(ctx, key); err != nil {
		return domain.SigningKey{}, err
	}
	return key, nil
}

func (s *SigningKeyService) Activate(ctx context.Context, kid string) error {
	if strings.TrimSpace(kid) == "" {
		return fmt.Errorf("kid is required")
	}
	return s.repo.Activate(ctx, kid, s.clock.Now().UTC())
}

func (s *SigningKeyService) Retire(ctx context.Context, kid string) error {
	if strings.TrimSpace(kid) == "" {
		return fmt.Errorf("kid is required")
	}
	active, err := s.repo.Active(ctx)
	if err != nil {
		return err
	}
	for _, item := range active {
		if item.KID == kid && len(active) <= 1 {
			return fmt.Errorf("cannot retire the last active signing key")
		}
	}
	return s.repo.Retire(ctx, kid, s.clock.Now().UTC())
}

func (s *SigningKeyService) List(ctx context.Context) ([]domain.SigningKey, error) {
	return s.repo.List(ctx)
}
