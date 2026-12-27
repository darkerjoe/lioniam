// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: OAuth handler constructor and request helper coverage tests
// +----------------------------------------------------------------------
package protocol

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestOAuthHandlerConstructorAndRequestHelpers(t *testing.T) {
	handler := NewHandler("https://issuer.example.com", nil, nil, "")
	if handler.Issuer != "https://issuer.example.com" || handler.SigningAlg != "RS256" {
		t.Fatalf("NewHandler defaults = %+v", handler)
	}
	handler = NewHandler("https://issuer.example.com", nil, nil, "ES256")
	handler.CookieSecure = true
	if handler.SigningAlg != "ES256" {
		t.Fatalf("NewHandler alg = %q", handler.SigningAlg)
	}
	queryRequest := httptest.NewRequest(http.MethodGet, "/oauth2/authorize?client_id=query-client", nil)
	if got := formValue(queryRequest, "client_id"); got != "query-client" {
		t.Fatalf("formValue query = %q", got)
	}
	postRequest := httptest.NewRequest(http.MethodPost, "/oauth2/token?client_id=query-client",
		strings.NewReader("client_id=post-client"))
	postRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err := postRequest.ParseForm(); err != nil {
		t.Fatalf("parse form: %v", err)
	}
	if got := formValue(postRequest, "client_id"); got != "post-client" {
		t.Fatalf("formValue post = %q", got)
	}
	recorder := httptest.NewRecorder()
	handler.clearCookie(recorder, "lioniam_session")
	cookies := recorder.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != "lioniam_session" || cookies[0].Value != "" ||
		!cookies[0].HttpOnly || !cookies[0].Secure || cookies[0].MaxAge != -1 {
		t.Fatalf("clear cookie = %+v", cookies)
	}
}
