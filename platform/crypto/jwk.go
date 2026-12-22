// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: 签名公钥转换为 JWK（M3 JWKS）
// +----------------------------------------------------------------------
package crypto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"fmt"
	"math/big"
)

// PublicJWK 返回当前签名公钥的公开 JWK。
func PublicJWK(key SigningKey) (map[string]any, error) {
	if key.Public == nil {
		return nil, fmt.Errorf("crypto: signing key has no public key")
	}
	jwk := map[string]any{"kid": key.KID, "use": "sig", "alg": key.Algorithm}
	switch public := key.Public.(type) {
	case *rsa.PublicKey:
		jwk["kty"] = "RSA"
		jwk["n"] = base64.RawURLEncoding.EncodeToString(public.N.Bytes())
		jwk["e"] = base64.RawURLEncoding.EncodeToString(big.NewInt(int64(public.E)).Bytes())
		return jwk, nil
	case *ecdsa.PublicKey:
		if public.Curve != elliptic.P256() {
			return nil, fmt.Errorf("crypto: unsupported EC curve")
		}
		size := (public.Curve.Params().BitSize + 7) / 8
		jwk["kty"] = "EC"
		jwk["crv"] = "P-256"
		jwk["x"] = base64.RawURLEncoding.EncodeToString(padBigInt(public.X, size))
		jwk["y"] = base64.RawURLEncoding.EncodeToString(padBigInt(public.Y, size))
		return jwk, nil
	default:
		return nil, fmt.Errorf("crypto: unsupported public key type %T", key.Public)
	}
}

func padBigInt(value *big.Int, size int) []byte {
	raw := value.Bytes()
	if len(raw) >= size {
		return raw
	}
	padded := make([]byte, size)
	copy(padded[size-len(raw):], raw)
	return padded
}
