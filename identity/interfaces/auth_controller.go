// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: 认证前端 MVC 控制器骨架（M2 实现完整认证用例）
// +----------------------------------------------------------------------
package interfaces

import "github.com/darkerjoe/liongo/mvc"

// AuthController 是 /v1/auth/* 的 MVC 控制器。
// M1 只提供 Session 占位，用于验证 MVC Fallback 装配；完整会话/CSRF/认证逻辑在 M2 实现。
type AuthController struct{}

// Session 返回当前会话摘要；M1 固定为未认证。
func (c *AuthController) Session(ctx *mvc.Context) (any, error) {
	return map[string]any{
		"authenticated":  false,
		"csrf_token":     "",
		"m1_placeholder": true,
	}, nil
}
