// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM platform/response/domain_test
// +----------------------------------------------------------------------
package response

import (
	"testing"

	platformdomain "github.com/darkerjoe/lioniam/platform/domain"
)

func TestDomainErrorPartsPrefersExplicitBusinessStatus(t *testing.T) {
	err := platformdomain.Validation("field", "sample.invalid", "field is invalid")
	err.HTTPStatus = 409
	err.BusinessCode = 45001
	status, code, message, ok := DomainErrorParts(err)
	if !ok || status != 409 || code != 45001 || message != "field is invalid" {
		t.Fatalf("domain error parts = status=%d code=%d message=%q ok=%v", status, code, message, ok)
	}
}

func TestFailDomainFallsBackToKindMapping(t *testing.T) {
	reply, ok := FailDomain(platformdomain.Conflict("application", "slug", "application.slug_conflict", "duplicate", nil))
	if !ok || reply.Attributes["api.status"] != 409 {
		t.Fatalf("conflict mapping = %+v ok=%v", reply, ok)
	}
}
