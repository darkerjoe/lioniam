// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: 角色领域模型（M2 租户系统角色）
// +----------------------------------------------------------------------
package domain

import (
	"errors"
	"time"
)

// ErrNotFound 表示角色不存在。
var ErrNotFound = errors.New("authz: not found")

// Role 是租户内角色。
type Role struct {
	ID          string
	TenantID    string
	Code        string
	Name        string
	Description string
	IsSystem    bool
	CreatedAt   time.Time
	UpdatedAt   time.Time
}
