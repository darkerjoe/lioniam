// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Route/Action 的统一 JSON 响应信封辅助
// +----------------------------------------------------------------------
package response

import (
	"github.com/darkerjoe/liongo/core"
)

// OK 返回成功信封（HTTP 200）。
func OK(data any) core.Reply {
	return core.Reply{
		Data: core.Envelope{Code: 0, Message: "ok", Data: data},
		Attributes: map[string]any{
			"api.status": 200,
		},
	}
}

// WithStatus 返回自定义 HTTP 状态的成功信封。
func WithStatus(status int, data any) core.Reply {
	return core.Reply{
		Data: core.Envelope{Code: 0, Message: "ok", Data: data},
		Attributes: map[string]any{
			"api.status": status,
		},
	}
}

// Fail 返回业务错误信封；status 为 HTTP 状态码，code 为业务码。
func Fail(status, code int, message string) core.Reply {
	return core.Reply{
		Data: core.Envelope{Code: code, Message: message, Data: nil},
		Attributes: map[string]any{
			"api.status": status,
		},
	}
}

// Raw 返回不做封装的 JSON（仅用于 health 等基础设施端点）。
func Raw(status int, data any) core.Reply {
	if status <= 0 {
		status = 200
	}
	return core.Reply{
		Data: data,
		Attributes: map[string]any{
			"api.status": status,
		},
	}
}
