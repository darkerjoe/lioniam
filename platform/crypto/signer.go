// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: JWT 签名器（按 KeyProvider 当前密钥签发）
// +----------------------------------------------------------------------
package crypto

import (
	"context"
	"fmt"
	"strings"

	"github.com/golang-jwt/jwt/v5"
)

// JWTSigner 使用 KeyProvider 的当前密钥签发 JWT。
type JWTSigner struct {
	keys KeyProvider
}

// NewJWTSigner 创建 JWT 签名器。
func NewJWTSigner(keys KeyProvider) *JWTSigner {
	return &JWTSigner{keys: keys}
}

// Sign 签发给定 claims 的 JWT，并在 JWT header 写入 kid。
func (s *JWTSigner) Sign(ctx context.Context, claims jwt.MapClaims) (string, error) {
	if s == nil || s.keys == nil {
		return "", fmt.Errorf("crypto: signer is not configured")
	}
	key, err := s.keys.Current(ctx)
	if err != nil {
		return "", err
	}
	method, err := signingMethod(key.Algorithm)
	if err != nil {
		return "", err
	}
	token := jwt.NewWithClaims(method, claims)
	if key.KID != "" {
		token.Header["kid"] = key.KID
	}
	signed, err := token.SignedString(key.Signer)
	if err != nil {
		return "", fmt.Errorf("crypto: sign jwt: %w", err)
	}
	return signed, nil
}

func signingMethod(algorithm string) (jwt.SigningMethod, error) {
	switch strings.ToUpper(strings.TrimSpace(algorithm)) {
	case "RS256":
		return jwt.SigningMethodRS256, nil
	case "ES256":
		return jwt.SigningMethodES256, nil
	default:
		return nil, fmt.Errorf("crypto: unsupported signing algorithm %q", algorithm)
	}
}
