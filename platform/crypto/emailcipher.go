// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Outbox 邮件正文 AES-256-GCM 加密（M2 加固）
// +----------------------------------------------------------------------
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"strings"
)

// EmailCipher 加密 Outbox 邮件正文，避免一次性链接明文落库。
type EmailCipher struct {
	aead cipher.AEAD
}

// LoadEmailCipher 从 base64 32 字节密钥构造加密器；非生产环境缺省使用固定开发密钥。
func LoadEmailCipher(encodedKey, env string) (*EmailCipher, error) {
	if strings.TrimSpace(encodedKey) == "" {
		if strings.EqualFold(env, "production") {
			return nil, fmt.Errorf("email payload key is required in production")
		}
		sum := sha256.Sum256([]byte("lioniam-development-email-payload-key"))
		encodedKey = base64.StdEncoding.EncodeToString(sum[:])
	}
	return NewEmailCipher(encodedKey)
}

// NewEmailCipher 使用 base64 编码的 32 字节密钥创建 AES-256-GCM 加密器。
func NewEmailCipher(encodedKey string) (*EmailCipher, error) {
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encodedKey))
	if err != nil || len(key) != 32 {
		return nil, fmt.Errorf("email payload key must be base64-encoded 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &EmailCipher{aead: aead}, nil
}

// SealString 加密字符串并返回 base64(nonce||ciphertext)。
func (c *EmailCipher) SealString(plaintext string) (string, error) {
	if c == nil || c.aead == nil {
		return "", fmt.Errorf("email cipher is not initialized")
	}
	nonce := make([]byte, c.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := c.aead.Seal(nonce, nonce, []byte(plaintext), nil)
	return base64.RawStdEncoding.EncodeToString(sealed), nil
}

// OpenString 解密 SealString 的输出。
func (c *EmailCipher) OpenString(encoded string) (string, error) {
	if c == nil || c.aead == nil {
		return "", fmt.Errorf("email cipher is not initialized")
	}
	data, err := base64.RawStdEncoding.DecodeString(encoded)
	if err != nil {
		return "", err
	}
	nonceSize := c.aead.NonceSize()
	if len(data) < nonceSize {
		return "", fmt.Errorf("email ciphertext is too short")
	}
	plain, err := c.aead.Open(nil, data[:nonceSize], data[nonceSize:], nil)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}
