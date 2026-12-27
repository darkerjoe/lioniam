// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM application/domain/errors
// +----------------------------------------------------------------------
package domain

import (
	"errors"

	platformdomain "github.com/darkerjoe/lioniam/platform/domain"
)

// 这些错误既保留稳定的 errors.Is 语义，也携带业务码/HTTP 状态，供接口层统一映射。
var (
	ErrNotFound        = applicationError(platformdomain.KindNotFound, "application.not_found", "资源不存在", 40400, 404)
	ErrSecretNotFound  = applicationError(platformdomain.KindNotFound, "application.secret_not_found", "资源不存在", 40400, 404)
	ErrRequestNotFound = applicationError(platformdomain.KindNotFound, "application.request_not_found", "资源不存在", 40400, 404)
	ErrInvalidClient   = applicationError(platformdomain.KindValidation, "application.invalid_client", "application invalid client", 0, 0)
	ErrDisabled        = applicationError(platformdomain.KindForbidden, "application.disabled", "application disabled", 0, 0)
	ErrAlreadyExists   = applicationError(platformdomain.KindConflict, "application.already_exists", "资源已存在", 44003, 409)
	ErrInvalidState    = applicationError(platformdomain.KindInvalidState, "application.invalid_state", "申请状态已变更", 45001, 409)
	ErrForbidden       = applicationError(platformdomain.KindForbidden, "application.forbidden", "无权限执行该操作", 40300, 403)
	ErrSelfReview      = applicationError(platformdomain.KindForbidden, "application.self_review", "无权限执行该操作", 40300, 403)
	ErrInvalidCatalog  = applicationError(platformdomain.KindValidation, "application.invalid_catalog", "权限键或资源类型未登记", 43005, 400)
)

func applicationError(kind platformdomain.Kind, code, message string, businessCode, httpStatus int) *platformdomain.Error {
	return &platformdomain.Error{
		Kind: kind, Code: code, Message: message, BusinessCode: businessCode, HTTPStatus: httpStatus,
		Cause: errors.New(message),
	}
}
