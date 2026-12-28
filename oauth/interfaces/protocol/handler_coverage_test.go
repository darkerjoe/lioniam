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

	oauthservice "github.com/darkerjoe/lioniam/oauth/service"
	platformcrypto "github.com/darkerjoe/lioniam/platform/crypto"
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

func TestOAuthProtocolValidationBranches(t *testing.T) {
	handler := &Handler{Service: &oauthservice.OAuthService{}}
	form := "application/x-www-form-urlencoded"
	for _, path := range []string{"/oauth2/token", "/oauth2/introspect", "/oauth2/revoke", "/oauth2/logout"} {
		recorder := serveHandler(handler, http.MethodPost, path, form, "%zz", nil)
		if recorder.Code != http.StatusBadRequest {
			t.Fatalf("%s invalid form status = %d, body=%s", path, recorder.Code, recorder.Body.String())
		}
	}
	for _, path := range []string{"/oauth2/introspect", "/oauth2/revoke"} {
		recorder := serveHandler(handler, http.MethodPost, path, form, "", map[string]string{
			"Authorization": "Basic " + basicAuth("", "secret"),
		})
		if recorder.Code != http.StatusUnauthorized || recorder.Header().Get("WWW-Authenticate") != `Basic realm="lioniam"` {
			t.Fatalf("%s empty basic client status=%d challenge=%q body=%s", path, recorder.Code,
				recorder.Header().Get("WWW-Authenticate"), recorder.Body.String())
		}
		recorder = serveHandler(handler, http.MethodPost, path, form, "client_id=other",
			map[string]string{"Authorization": "Basic " + basicAuth("client", "secret")})
		if recorder.Code != http.StatusBadRequest {
			t.Fatalf("%s multiple client auth status=%d body=%s", path, recorder.Code, recorder.Body.String())
		}
	}
	invalidKeyHandler := &Handler{Keys: &handlerKeyProvider{keys: []platformcrypto.SigningKey{{KID: "invalid", Algorithm: "ES256"}}}}
	recorder := serveHandler(invalidKeyHandler, http.MethodGet, "/oauth2/jwks", "", "", nil)
	if recorder.Code != http.StatusInternalServerError {
		t.Fatalf("jwks invalid key status = %d, body=%s", recorder.Code, recorder.Body.String())
	}
}
