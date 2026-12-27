// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM platform/response/domain
// +----------------------------------------------------------------------
package response

import (
	"net/http"

	"github.com/darkerjoe/liongo/core"
	platformdomain "github.com/darkerjoe/lioniam/platform/domain"
)

// DomainErrorParts converts the shared domain error taxonomy into HTTP status,
// business code and message. Explicit HTTPStatus/BusinessCode take precedence
// over the default codes derived from Kind.
func DomainErrorParts(err error) (int, int, string, bool) {
	domainErr, ok := platformdomain.As(err)
	if !ok {
		return 0, 0, "", false
	}
	status, code := 0, 0
	switch domainErr.Kind {
	case platformdomain.KindValidation:
		status, code = http.StatusBadRequest, 40000
	case platformdomain.KindConflict:
		status, code = http.StatusConflict, 44003
	case platformdomain.KindNotFound:
		status, code = http.StatusNotFound, 40400
	case platformdomain.KindForbidden:
		status, code = http.StatusForbidden, 40300
	case platformdomain.KindUnauthenticated:
		status, code = http.StatusUnauthorized, 40100
	case platformdomain.KindInvalidState:
		status, code = http.StatusConflict, 45001
	case platformdomain.KindRateLimited:
		status, code = http.StatusTooManyRequests, 42900
	case platformdomain.KindInternal:
		status, code = http.StatusInternalServerError, 50000
	default:
		status, code = http.StatusBadRequest, 40000
	}
	if domainErr.HTTPStatus != 0 {
		status = domainErr.HTTPStatus
	}
	if domainErr.BusinessCode != 0 {
		code = domainErr.BusinessCode
	}
	message := domainErr.Message
	if message == "" {
		message = domainErr.Error()
	}
	return status, code, message, true
}

// FailDomain converts the shared domain error taxonomy into the standard API envelope.
// It returns false when err is not a structured domain error.
func FailDomain(err error) (core.Reply, bool) {
	status, code, message, ok := DomainErrorParts(err)
	if !ok {
		return core.Reply{}, false
	}
	return Fail(status, code, message), true
}
