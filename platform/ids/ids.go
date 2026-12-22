// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: UUIDv7 标识生成
// +----------------------------------------------------------------------
package ids

import (
	"fmt"

	"github.com/google/uuid"
)

// New 生成 UUIDv7 字符串。
func New() (string, error) {
	id, err := uuid.NewV7()
	if err != nil {
		return "", fmt.Errorf("ids: generate uuidv7: %w", err)
	}
	return id.String(), nil
}

// MustNew 生成 UUIDv7；失败时 panic，仅用于启动装配或测试夹具。
func MustNew() string {
	id, err := New()
	if err != nil {
		panic(err)
	}
	return id
}
