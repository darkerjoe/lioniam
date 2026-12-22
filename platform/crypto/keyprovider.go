// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: 令牌签名密钥提供者（文件密钥集）
// +----------------------------------------------------------------------
package crypto

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"strings"
	"sync"
)

// SigningKey 是令牌签名所需的当前密钥。
type SigningKey struct {
	KID       string
	Algorithm string
	Signer    crypto.Signer
	Public    crypto.PublicKey
}

// KeyProvider 提供当前签名密钥、JWKS 公钥集合与按 kid 校验密钥。
type KeyProvider interface {
	Current(ctx context.Context) (SigningKey, error)
	Keys(ctx context.Context) ([]SigningKey, error)
	Find(ctx context.Context, kid string) (SigningKey, error)
}

// FileKeyProvider 从 PEM 私钥文件加载单个签名密钥。
// 配置为空时 Current 返回明确错误；不允许在无密钥时静默签发。
type FileKeyProvider struct {
	path      string
	kid       string
	algorithm string

	mu  sync.RWMutex
	key *SigningKey
}

// NewFileKeyProvider 创建文件密钥提供者。
func NewFileKeyProvider(path, kid, algorithm string) *FileKeyProvider {
	return &FileKeyProvider{path: path, kid: kid, algorithm: strings.TrimSpace(algorithm)}
}

// Current 返回当前签名密钥；首次调用时读取并校验文件。
func (p *FileKeyProvider) Current(ctx context.Context) (SigningKey, error) {
	if err := ctx.Err(); err != nil {
		return SigningKey{}, err
	}
	if p == nil || strings.TrimSpace(p.path) == "" {
		return SigningKey{}, fmt.Errorf("crypto: signing key file is not configured")
	}
	p.mu.RLock()
	if p.key != nil {
		key := *p.key
		p.mu.RUnlock()
		return key, nil
	}
	p.mu.RUnlock()

	p.mu.Lock()
	defer p.mu.Unlock()
	if p.key != nil {
		return *p.key, nil
	}
	raw, err := os.ReadFile(p.path)
	if err != nil {
		return SigningKey{}, fmt.Errorf("crypto: read signing key: %w", err)
	}
	signer, err := parsePrivateKey(raw)
	if err != nil {
		return SigningKey{}, err
	}
	alg := strings.ToUpper(strings.TrimSpace(p.algorithm))
	if alg == "" {
		alg = defaultAlgorithm(signer)
	}
	if err := validateKeyAlgorithm(signer, alg); err != nil {
		return SigningKey{}, err
	}
	kid := strings.TrimSpace(p.kid)
	if kid == "" {
		kid = "v1"
	}
	key := SigningKey{KID: kid, Algorithm: alg, Signer: signer, Public: signer.Public()}
	p.key = &key
	return key, nil
}

// Keys 返回当前唯一的签名公钥。
func (p *FileKeyProvider) Keys(ctx context.Context) ([]SigningKey, error) {
	key, err := p.Current(ctx)
	if err != nil {
		return nil, err
	}
	return []SigningKey{key}, nil
}

// Find 按 kid 查找签名密钥；kid 必须与当前密钥一致。
func (p *FileKeyProvider) Find(ctx context.Context, kid string) (SigningKey, error) {
	key, err := p.Current(ctx)
	if err != nil {
		return SigningKey{}, err
	}
	if strings.TrimSpace(kid) == "" || kid != key.KID {
		return SigningKey{}, fmt.Errorf("crypto: signing key %q was not found", kid)
	}
	return key, nil
}

func parsePrivateKey(raw []byte) (crypto.Signer, error) {
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, fmt.Errorf("crypto: signing key is not valid PEM")
	}
	switch block.Type {
	case "RSA PRIVATE KEY":
		key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("crypto: parse rsa private key: %w", err)
		}
		return key, nil
	case "EC PRIVATE KEY":
		key, err := x509.ParseECPrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("crypto: parse ec private key: %w", err)
		}
		return key, nil
	case "PRIVATE KEY":
		key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("crypto: parse pkcs8 private key: %w", err)
		}
		switch typed := key.(type) {
		case *rsa.PrivateKey:
			return typed, nil
		case *ecdsa.PrivateKey:
			return typed, nil
		default:
			return nil, fmt.Errorf("crypto: unsupported private key type %T", key)
		}
	default:
		return nil, fmt.Errorf("crypto: unsupported PEM block %q", block.Type)
	}
}

func defaultAlgorithm(signer crypto.Signer) string {
	switch signer.(type) {
	case *rsa.PrivateKey:
		return "RS256"
	case *ecdsa.PrivateKey:
		return "ES256"
	default:
		return ""
	}
}

func validateKeyAlgorithm(signer crypto.Signer, algorithm string) error {
	switch algorithm {
	case "RS256":
		key, ok := signer.(*rsa.PrivateKey)
		if !ok {
			return fmt.Errorf("crypto: RS256 requires an RSA private key")
		}
		if key.N.BitLen() < 2048 {
			return fmt.Errorf("crypto: RSA key must be at least 2048 bits")
		}
	case "ES256":
		key, ok := signer.(*ecdsa.PrivateKey)
		if !ok || key.Curve.Params().BitSize != 256 {
			return fmt.Errorf("crypto: ES256 requires a P-256 EC private key")
		}
	default:
		return fmt.Errorf("crypto: unsupported signing algorithm %q", algorithm)
	}
	return nil
}
