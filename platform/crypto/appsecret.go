// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: OAuth app_secret 生成与 pepper HMAC 校验（M3）
// +----------------------------------------------------------------------
package crypto

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
)

// GenerateAppSecret 生成高熵 app_secret 与短前缀。
func GenerateAppSecret() (secret, prefix string, err error) {
	token, err := RandomToken()
	if err != nil {
		return "", "", err
	}
	secret = "liam_" + token
	if len(secret) > 8 {
		prefix = secret[:8]
	} else {
		prefix = secret
	}
	return secret, prefix, nil
}

// HashAppSecret 使用服务端 pepper 对 app_secret 做 HMAC-SHA-256。
func HashAppSecret(secret, pepper string) string {
	mac := hmac.New(sha256.New, []byte(pepper))
	_, _ = mac.Write([]byte(secret))
	return hex.EncodeToString(mac.Sum(nil))
}

// VerifyAppSecret 常数时间比较 app_secret。
func VerifyAppSecret(secret, expectedHash, pepper string) bool {
	actual := HashAppSecret(secret, pepper)
	return hmac.Equal([]byte(actual), []byte(expectedHash))
}
