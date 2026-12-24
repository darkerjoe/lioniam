// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: 可复用的领域错误分类
// +----------------------------------------------------------------------
package domain

import (
	"errors"
	"fmt"
)

// Kind 是领域错误的粗分类，接口层用它映射 HTTP 状态与公共错误码。
type Kind string

const (
	KindValidation      Kind = "validation"
	KindConflict        Kind = "conflict"
	KindNotFound        Kind = "not_found"
	KindForbidden       Kind = "forbidden"
	KindUnauthenticated Kind = "unauthenticated"
	KindInvalidState    Kind = "invalid_state"
	KindRateLimited     Kind = "rate_limited"
	KindInternal        Kind = "internal"
)

// Error 是跨聚合复用的结构化领域错误。Code 是稳定业务码，Message 是对外可读信息，
// Cause 保留原哨兵错误，便于旧调用方继续使用 errors.Is。
type Error struct {
	Kind         Kind
	Code         string
	Resource     string
	Field        string
	Message      string
	HTTPStatus   int
	BusinessCode int
	Cause        error
}

func (e *Error) Error() string {
	if e == nil {
		return "<nil>"
	}
	if e.Message != "" {
		return e.Message
	}
	if e.Cause != nil {
		return e.Cause.Error()
	}
	return fmt.Sprintf("%s: %s", e.Kind, e.Code)
}

func (e *Error) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

// Validation 创建字段级校验错误。
func Validation(field, code, message string) *Error {
	return &Error{Kind: KindValidation, Code: code, Field: field, Message: message}
}

// Conflict 创建资源冲突错误；cause 通常是旧哨兵错误。
func Conflict(resource, field, code, message string, cause error) *Error {
	return &Error{
		Kind: KindConflict, Code: code, Resource: resource, Field: field,
		Message: message, Cause: cause,
	}
}

// NotFound 创建资源不存在错误。
func NotFound(resource, code, message string, cause error) *Error {
	return &Error{Kind: KindNotFound, Code: code, Resource: resource, Message: message, Cause: cause}
}

// Forbidden 创建权限错误。
func Forbidden(resource, code, message string, cause error) *Error {
	return &Error{Kind: KindForbidden, Code: code, Resource: resource, Message: message, Cause: cause}
}

// InvalidState 创建状态错误。
func InvalidState(resource, code, message string, cause error) *Error {
	return &Error{Kind: KindInvalidState, Code: code, Resource: resource, Message: message, Cause: cause}
}

// As 从错误链中取出结构化领域错误。
func As(err error) (*Error, bool) {
	var target *Error
	if errors.As(err, &target) {
		return target, true
	}
	return nil, false
}
