package response

import (
	"net/http"

	"github.com/darkerjoe/liongo/core"
	platformdomain "github.com/darkerjoe/lioniam/platform/domain"
)

// FailDomain converts the shared domain error taxonomy into the standard API envelope.
// It returns false when err is not a structured domain error.
func FailDomain(err error) (core.Reply, bool) {
	domainErr, ok := platformdomain.As(err)
	if !ok {
		return core.Reply{}, false
	}
	switch domainErr.Kind {
	case platformdomain.KindValidation:
		return Fail(http.StatusBadRequest, 40000, domainErr.Error()), true
	case platformdomain.KindConflict:
		return Fail(http.StatusConflict, 44003, domainErr.Error()), true
	case platformdomain.KindNotFound:
		return Fail(http.StatusNotFound, 40400, domainErr.Error()), true
	case platformdomain.KindForbidden:
		return Fail(http.StatusForbidden, 40300, domainErr.Error()), true
	case platformdomain.KindInvalidState:
		return Fail(http.StatusConflict, 45001, domainErr.Error()), true
	default:
		return core.Reply{}, false
	}
}
