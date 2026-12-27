// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: OAuth protocol HTTP handler tests
// +----------------------------------------------------------------------
package protocol

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	oauthservice "github.com/darkerjoe/lioniam/oauth/service"
	"github.com/darkerjoe/lioniam/platform/crypto"
)

var (
	handlerKeyOnce sync.Once
	handlerTestKey crypto.SigningKey
)

func handlerSigningKey(t *testing.T) crypto.SigningKey {
	t.Helper()
	handlerKeyOnce.Do(func() {
		privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			panic(err)
		}
		handlerTestKey = crypto.SigningKey{
			KID: "handler-test-kid", Algorithm: "ES256", Signer: privateKey, Public: &privateKey.PublicKey,
		}
	})
	return handlerTestKey
}

type handlerKeyProvider struct {
	keys []crypto.SigningKey
	err  error
}

func (p *handlerKeyProvider) Current(context.Context) (crypto.SigningKey, error) {
	if p.err != nil {
		return crypto.SigningKey{}, p.err
	}
	if len(p.keys) == 0 {
		return crypto.SigningKey{}, errors.New("no signing key")
	}
	return p.keys[0], nil
}

func (p *handlerKeyProvider) Keys(context.Context) ([]crypto.SigningKey, error) {
	if p.err != nil {
		return nil, p.err
	}
	return p.keys, nil
}

func (p *handlerKeyProvider) Find(_ context.Context, kid string) (crypto.SigningKey, error) {
	if p.err != nil {
		return crypto.SigningKey{}, p.err
	}
	for _, key := range p.keys {
		if key.KID == kid {
			return key, nil
		}
	}
	return crypto.SigningKey{}, errors.New("key not found")
}

func serveHandler(handler *Handler, method, target, contentType, body string, headers map[string]string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, target, strings.NewReader(body))
	if contentType != "" {
		request.Header.Set("Content-Type", contentType)
	}
	for key, value := range headers {
		request.Header.Set(key, value)
	}
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	return recorder
}

func decodeHandlerJSON(t *testing.T, recorder *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response %q: %v", recorder.Body.String(), err)
	}
	return body
}

func TestOAuthDiscoveryAndJWKS(t *testing.T) {
	handler := &Handler{
		Issuer: "https://issuer.example.com/", SigningAlg: "ES256",
		Keys: &handlerKeyProvider{keys: []crypto.SigningKey{handlerSigningKey(t)}},
	}
	recorder := serveHandler(handler, http.MethodGet, "/.well-known/openid-configuration", "", "", nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("discovery status = %d, body=%s", recorder.Code, recorder.Body.String())
	}
	body := decodeHandlerJSON(t, recorder)
	if body["issuer"] != "https://issuer.example.com" || body["token_endpoint"] != "https://issuer.example.com/oauth2/token" {
		t.Fatalf("discovery body = %+v", body)
	}
	algorithms, ok := body["id_token_signing_alg_values_supported"].([]any)
	if !ok || len(algorithms) != 1 || algorithms[0] != "ES256" {
		t.Fatalf("algorithms = %+v", body["id_token_signing_alg_values_supported"])
	}
	recorder = serveHandler(handler, http.MethodPost, "/.well-known/oauth-authorization-server", "", "", nil)
	if recorder.Code != http.StatusMethodNotAllowed || recorder.Header().Get("Allow") != http.MethodGet {
		t.Fatalf("discovery method status=%d allow=%q", recorder.Code, recorder.Header().Get("Allow"))
	}

	recorder = serveHandler(handler, http.MethodGet, "/oauth2/jwks", "", "", nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("jwks status = %d, body=%s", recorder.Code, recorder.Body.String())
	}
	body = decodeHandlerJSON(t, recorder)
	keys, ok := body["keys"].([]any)
	if !ok || len(keys) != 1 {
		t.Fatalf("jwks keys = %+v", body["keys"])
	}
	recorder = serveHandler(handler, http.MethodPost, "/oauth2/jwks", "", "", nil)
	if recorder.Code != http.StatusMethodNotAllowed || recorder.Header().Get("Allow") != http.MethodGet {
		t.Fatalf("jwks method status=%d allow=%q", recorder.Code, recorder.Header().Get("Allow"))
	}
	recorder = serveHandler(&Handler{Keys: nil}, http.MethodGet, "/oauth2/jwks", "", "", nil)
	if recorder.Code != http.StatusInternalServerError || decodeHandlerJSON(t, recorder)["error"] != "server_error" {
		t.Fatalf("jwks without keys status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	recorder = serveHandler(&Handler{Keys: &handlerKeyProvider{err: errors.New("keys down")}}, http.MethodGet, "/oauth2/jwks", "", "", nil)
	if recorder.Code != http.StatusInternalServerError || decodeHandlerJSON(t, recorder)["error"] != "server_error" {
		t.Fatalf("jwks failing keys status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	recorder = serveHandler(handler, http.MethodGet, "/unknown", "", "", nil)
	if recorder.Code != http.StatusNotFound {
		t.Fatalf("unknown endpoint status = %d", recorder.Code)
	}
}

func TestOAuthProtocolEndpointsWithoutService(t *testing.T) {
	handler := &Handler{}
	form := "application/x-www-form-urlencoded"
	cases := []struct {
		name   string
		method string
		target string
		ctype  string
		want   int
		allow  string
	}{
		{"authorize", http.MethodGet, "/oauth2/authorize?client_id=x", "", http.StatusServiceUnavailable, ""},
		{"token", http.MethodPost, "/oauth2/token", form, http.StatusServiceUnavailable, ""},
		{"introspect", http.MethodPost, "/oauth2/introspect", form, http.StatusServiceUnavailable, ""},
		{"revoke", http.MethodPost, "/oauth2/revoke", form, http.StatusServiceUnavailable, ""},
		{"userinfo", http.MethodGet, "/oauth2/userinfo", "", http.StatusServiceUnavailable, ""},
		{"logout", http.MethodGet, "/oauth2/logout", "", http.StatusServiceUnavailable, ""},
		{"authorize method", http.MethodPost, "/oauth2/authorize", "", http.StatusMethodNotAllowed, http.MethodGet},
		{"token method", http.MethodGet, "/oauth2/token", "", http.StatusMethodNotAllowed, http.MethodPost},
		{"introspect method", http.MethodGet, "/oauth2/introspect", "", http.StatusMethodNotAllowed, http.MethodPost},
		{"revoke method", http.MethodGet, "/oauth2/revoke", "", http.StatusMethodNotAllowed, http.MethodPost},
		{"userinfo method", http.MethodDelete, "/oauth2/userinfo", "", http.StatusMethodNotAllowed, "GET, POST"},
		{"logout method", http.MethodDelete, "/oauth2/logout", "", http.StatusMethodNotAllowed, "GET, POST"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			recorder := serveHandler(handler, test.method, test.target, test.ctype, "", nil)
			if recorder.Code != test.want {
				t.Fatalf("status = %d, want %d, body=%s", recorder.Code, test.want, recorder.Body.String())
			}
			if test.allow != "" && recorder.Header().Get("Allow") != test.allow {
				t.Fatalf("Allow = %q, want %q", recorder.Header().Get("Allow"), test.allow)
			}
			if test.want == http.StatusServiceUnavailable {
				if body := decodeHandlerJSON(t, recorder); body["error"] != "temporarily_unavailable" {
					t.Fatalf("body = %+v", body)
				}
			}
		})
	}
}

func TestOAuthTokenAndPostEndpointValidation(t *testing.T) {
	handler := &Handler{Service: &oauthservice.OAuthService{}}
	form := "application/x-www-form-urlencoded"
	recorder := serveHandler(handler, http.MethodPost, "/oauth2/token", "text/plain", "", nil)
	if recorder.Code != http.StatusBadRequest || decodeHandlerJSON(t, recorder)["error"] != "invalid_request" {
		t.Fatalf("token bad content type status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	recorder = serveHandler(handler, http.MethodPost, "/oauth2/introspect", "text/plain", "", nil)
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("introspect bad content type status=%d", recorder.Code)
	}
	recorder = serveHandler(handler, http.MethodPost, "/oauth2/revoke", "text/plain", "", nil)
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("revoke bad content type status=%d", recorder.Code)
	}
	// Basic auth without a client id is rejected before the service is called.
	recorder = serveHandler(handler, http.MethodPost, "/oauth2/token", form, "",
		map[string]string{"Authorization": "Basic " + basicAuth("", "secret")})
	if recorder.Code != http.StatusUnauthorized || decodeHandlerJSON(t, recorder)["error"] != "invalid_client" {
		t.Fatalf("token empty basic client status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if recorder.Header().Get("WWW-Authenticate") != `Basic realm="lioniam"` {
		t.Fatalf("WWW-Authenticate = %q", recorder.Header().Get("WWW-Authenticate"))
	}
	// Form client_id plus Basic auth client_id conflict is rejected as multiple methods.
	recorder = serveHandler(handler, http.MethodPost, "/oauth2/token", form, "client_id=other&grant_type=authorization_code",
		map[string]string{"Authorization": "Basic " + basicAuth("client", "secret")})
	if recorder.Code != http.StatusBadRequest || decodeHandlerJSON(t, recorder)["error"] != "invalid_request" {
		t.Fatalf("token multiple client auth status=%d body=%s", recorder.Code, recorder.Body.String())
	}
}

func basicAuth(username, password string) string {
	return base64.StdEncoding.EncodeToString([]byte(username + ":" + password))
}

func TestOAuthUserInfoCredentialErrors(t *testing.T) {
	handler := &Handler{Service: &oauthservice.OAuthService{}}
	recorder := serveHandler(handler, http.MethodGet, "/oauth2/userinfo", "", "", nil)
	if recorder.Code != http.StatusUnauthorized || decodeHandlerJSON(t, recorder)["error"] != "invalid_token" {
		t.Fatalf("userinfo missing token status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if recorder.Header().Get("WWW-Authenticate") != `Bearer realm="lioniam"` {
		t.Fatalf("challenge = %q", recorder.Header().Get("WWW-Authenticate"))
	}
	recorder = serveHandler(handler, http.MethodGet, "/oauth2/userinfo", "", "",
		map[string]string{"Authorization": "Basic abc"})
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("userinfo wrong auth scheme status=%d", recorder.Code)
	}
	recorder = serveHandler(handler, http.MethodPost, "/oauth2/userinfo", "application/x-www-form-urlencoded", "foo=bar", nil)
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("userinfo post without token status=%d", recorder.Code)
	}
	// A malformed body is rejected before the service call.
	recorder = serveHandler(handler, http.MethodPost, "/oauth2/userinfo", "application/x-www-form-urlencoded", "%zz", nil)
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("userinfo invalid form status=%d body=%s", recorder.Code, recorder.Body.String())
	}
}

func TestOAuthParseClientAuth(t *testing.T) {
	formValues := func(values url.Values, auth string) *http.Request {
		request := httptest.NewRequest(http.MethodPost, "/oauth2/token", strings.NewReader(values.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if auth != "" {
			request.Header.Set("Authorization", auth)
		}
		if err := request.ParseForm(); err != nil {
			t.Fatalf("parse form: %v", err)
		}
		return request
	}
	request := formValues(url.Values{"client_id": {"client"}, "client_secret": {"secret"}}, "")
	id, secret, method, authErr := parseClientAuth(request)
	if authErr != nil || id != "client" || secret != "secret" || method != "client_secret_post" {
		t.Fatalf("post auth = %q %q %q %v", id, secret, method, authErr)
	}
	request = formValues(url.Values{"client_id": {"client"}}, "Basic "+basicAuth("client", "secret"))
	id, secret, method, authErr = parseClientAuth(request)
	if authErr != nil || id != "client" || secret != "secret" || method != "client_secret_basic" {
		t.Fatalf("basic auth = %q %q %q %v", id, secret, method, authErr)
	}
	request = formValues(url.Values{"client_secret": {"secret"}}, "Basic "+basicAuth("client", "secret"))
	if _, _, _, authErr = parseClientAuth(request); authErr == nil || authErr.Code != "invalid_request" || authErr.Status != http.StatusBadRequest {
		t.Fatalf("multiple auth err = %+v", authErr)
	}
	request = formValues(url.Values{"client_id": {"other"}}, "Basic "+basicAuth("client", "secret"))
	if _, _, _, authErr = parseClientAuth(request); authErr == nil || authErr.Code != "invalid_request" {
		t.Fatalf("mismatched basic client err = %+v", authErr)
	}
	request = formValues(url.Values{}, "")
	id, secret, method, authErr = parseClientAuth(request)
	if authErr != nil || id != "" || secret != "" || method != "none" {
		t.Fatalf("anonymous auth = %q %q %q %v", id, secret, method, authErr)
	}
}

func TestOAuthHandlerErrorMapping(t *testing.T) {
	handler := &Handler{}
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/oauth2/authorize", nil)
	handler.writeError(recorder, request, &oauthservice.OAuthError{Code: "invalid_request", Description: "bad", Status: http.StatusBadRequest})
	if recorder.Code != http.StatusBadRequest || decodeHandlerJSON(t, recorder)["error"] != "invalid_request" {
		t.Fatalf("writeError status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	recorder = httptest.NewRecorder()
	request = httptest.NewRequest(http.MethodGet, "/oauth2/authorize", nil)
	handler.writeError(recorder, request, &oauthservice.OAuthError{
		Code: "invalid_request", Description: "bad", Status: http.StatusFound, RedirectURL: "https://client.example.com/callback?error=invalid_request",
	})
	if recorder.Code != http.StatusFound || recorder.Header().Get("Location") != "https://client.example.com/callback?error=invalid_request" {
		t.Fatalf("redirect writeError status=%d location=%q", recorder.Code, recorder.Header().Get("Location"))
	}
	recorder = httptest.NewRecorder()
	handler.writeError(recorder, request, errors.New("boom"))
	if recorder.Code != http.StatusInternalServerError || decodeHandlerJSON(t, recorder)["error"] != "server_error" {
		t.Fatalf("generic writeError status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	recorder = httptest.NewRecorder()
	handler.notImplemented(recorder, httptest.NewRequest(http.MethodGet, "/", nil))
	if recorder.Code != http.StatusNotImplemented {
		t.Fatalf("notImplemented status=%d", recorder.Code)
	}
	recorder = httptest.NewRecorder()
	handler.notImplemented(recorder, httptest.NewRequest(http.MethodDelete, "/", nil))
	if recorder.Code != http.StatusMethodNotAllowed {
		t.Fatalf("notImplemented method status=%d", recorder.Code)
	}
}
