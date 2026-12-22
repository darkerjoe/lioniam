// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: 密码哈希（PBKDF2-HMAC-SHA256，兼容 identity 模块编码格式）
// +----------------------------------------------------------------------
package crypto

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	passwordHashAlgorithm  = "pbkdf2-sha256" // #nosec G101 -- algorithm identifier, not a credential
	PasswordHashIterations = 600_000
	passwordSaltLength     = 16
	passwordKeyLength      = 32
	passwordMinRunes       = 12
	passwordMaxRunes       = 128
	passwordMaxIterations  = 10_000_000
)

// DummyPasswordHash 是有效占位哈希，用于登录失败时保持相近的计算成本。
const DummyPasswordHash = "pbkdf2-sha256$600000$McBM83HP+ECOJNUzLVo5hA$1XDn2cT0aaravDUqY6laxfGceln9lHMvcQx5I9w8Xdo" // #nosec G101 -- timing-equalization dummy hash, not a credential

// HashPassword 生成 pbkdf2-sha256$<iterations>$<salt>$<key> 格式的密码哈希。
func HashPassword(password string) (string, error) {
	return hashPassword(password, PasswordHashIterations)
}

func hashPassword(password string, iterations int) (string, error) {
	if password == "" {
		return "", fmt.Errorf("crypto: password must not be empty")
	}
	if iterations <= 0 || iterations > passwordMaxIterations {
		return "", fmt.Errorf("crypto: password iterations out of range")
	}
	salt := make([]byte, passwordSaltLength)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("crypto: generate password salt: %w", err)
	}
	key, err := pbkdf2.Key(sha256.New, password, salt, iterations, passwordKeyLength)
	if err != nil {
		return "", fmt.Errorf("crypto: derive password hash: %w", err)
	}
	return fmt.Sprintf("%s$%d$%s$%s",
		passwordHashAlgorithm,
		iterations,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key),
	), nil
}

// VerifyPassword 以常数时间比较密码与已存储哈希。
func VerifyPassword(encodedHash, password string) (bool, error) {
	if password == "" {
		return false, nil
	}
	iterations, salt, key, err := parsePasswordHash(encodedHash)
	if err != nil {
		return false, err
	}
	actual, err := pbkdf2.Key(sha256.New, password, salt, iterations, len(key))
	if err != nil {
		return false, fmt.Errorf("crypto: derive password hash: %w", err)
	}
	return subtle.ConstantTimeCompare(actual, key) == 1, nil
}

// ValidatePassword 执行 v1 密码策略的可本地校验部分。
// 最小 12 个 Unicode 字符、最大 128 个字符；禁止空密码。
func ValidatePassword(password string) error {
	count := utf8.RuneCountInString(password)
	if count < passwordMinRunes {
		return fmt.Errorf("password must be at least %d characters", passwordMinRunes)
	}
	if count > passwordMaxRunes {
		return fmt.Errorf("password must be at most %d characters", passwordMaxRunes)
	}
	return nil
}

func parsePasswordHash(encoded string) (iterations int, salt, key []byte, err error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 4 {
		return 0, nil, nil, fmt.Errorf("crypto: invalid password hash format")
	}
	if parts[0] != passwordHashAlgorithm {
		return 0, nil, nil, fmt.Errorf("crypto: unsupported password hash algorithm")
	}
	iterations, err = strconv.Atoi(parts[1])
	if err != nil || iterations <= 0 || iterations > passwordMaxIterations {
		return 0, nil, nil, fmt.Errorf("crypto: invalid password hash iterations")
	}
	salt, err = base64.RawStdEncoding.DecodeString(parts[2])
	if err != nil || len(salt) != passwordSaltLength {
		return 0, nil, nil, fmt.Errorf("crypto: invalid password hash salt")
	}
	key, err = base64.RawStdEncoding.DecodeString(parts[3])
	if err != nil || len(key) != passwordKeyLength {
		return 0, nil, nil, fmt.Errorf("crypto: invalid password hash key")
	}
	return iterations, salt, key, nil
}
