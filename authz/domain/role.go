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

// ErrNotFound 表示角色/绑定/资源不存在。
var ErrNotFound = errors.New("authz: not found")

var (
	ErrForbidden = errors.New("authz: forbidden")
	ErrConflict  = errors.New("authz: conflict")
)

// Role 是租户内角色。
type Role struct {
	ID            string
	TenantID      string
	Code          string
	Name          string
	Description   string
	IsSystem      bool
	PermissionIDs []string
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

type RoleBinding struct {
	ID              string
	TenantID        string
	SubjectType     string
	SubjectID       string
	RoleID          string
	GrantedByUserID string
	CreatedAt       time.Time
}

type TenantAccess struct {
	TenantID    string
	Name        string
	Permissions []string
}

type PlatformAdmin struct {
	UserID          string
	GrantedByUserID string
	CreatedAt       time.Time
	DisplayName     string
	Email           string
}
