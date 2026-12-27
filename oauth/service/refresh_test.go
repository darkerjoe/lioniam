// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM oauth/service/refresh_test
// +----------------------------------------------------------------------
package service

import (
	"errors"
	"testing"

	"github.com/darkerjoe/lioniam/oauth/domain"
)

func TestMapRefreshRotateError(t *testing.T) {
	err := mapRefreshRotateError(domain.ErrRefreshTokenNotFound)
	oauthErr, ok := err.(*OAuthError)
	if !ok || oauthErr.Code != "invalid_grant" || oauthErr.Status != 400 {
		t.Fatalf("rotate race error = %#v, want invalid_grant", err)
	}

	databaseErr := errors.New("database unavailable")
	if mapped := mapRefreshRotateError(databaseErr); !errors.Is(mapped, databaseErr) {
		t.Fatalf("database error = %v, want original error", mapped)
	}
}
