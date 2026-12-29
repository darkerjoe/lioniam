// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: identity/infra/authn/wechat 多 channel 驱动测试
// +----------------------------------------------------------------------
package wechat

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/darkerjoe/lioniam/identity/authn"
)

func TestValidateConfig(t *testing.T) {
	driver := New(nil)
	provider := authn.Provider{
		Channel: ChannelWebQR,
		Config:  json.RawMessage(`{"app_id":"wx-test","redirect_uri":"https://app.example/callback"}`),
		Secrets: map[string]string{"app_secret": "secret"},
	}
	if err := driver.ValidateConfig(provider); err != nil {
		t.Fatalf("ValidateConfig: %v", err)
	}
	provider.Secrets = nil
	if err := driver.ValidateConfig(provider); !errors.Is(err, authn.ErrInvalidInput) {
		t.Fatalf("missing secret err = %v", err)
	}
	provider.Channel = "unknown"
	provider.Secrets = map[string]string{"app_secret": "secret"}
	if err := driver.ValidateConfig(provider); !errors.Is(err, authn.ErrInvalidInput) {
		t.Fatalf("unknown channel err = %v", err)
	}
}

func TestAuthorizationURL(t *testing.T) {
	driver := New(nil)
	web := authn.Provider{
		Channel: ChannelWebQR,
		Config:  json.RawMessage(`{"app_id":"wx-test","authorize_url":"https://open.weixin.qq.com/connect/qrconnect"}`),
	}
	got, err := driver.AuthorizationURL(context.Background(), authn.RedirectRequest{
		Provider: web, RedirectURI: "https://iam.example/auth/callback", State: "state-1",
	})
	if err != nil {
		t.Fatalf("AuthorizationURL: %v", err)
	}
	parsed, err := url.Parse(got)
	if err != nil {
		t.Fatalf("parse url: %v", err)
	}
	query := parsed.Query()
	if query.Get("appid") != "wx-test" || query.Get("redirect_uri") != "https://iam.example/auth/callback" ||
		query.Get("scope") != "snsapi_login" || query.Get("state") != "state-1" || parsed.Fragment != "wechat_redirect" {
		t.Fatalf("authorization url = %s", got)
	}

	official := authn.Provider{
		Channel: ChannelOfficialAccountH5,
		Config:  json.RawMessage(`{"app_id":"wx-oa","authorize_url":"https://open.weixin.qq.com/connect/oauth2/authorize","scope":"snsapi_userinfo"}`),
	}
	got, err = driver.AuthorizationURL(context.Background(), authn.RedirectRequest{
		Provider: official, RedirectURI: "https://iam.example/auth/callback", State: "state-2",
	})
	if err != nil {
		t.Fatalf("official AuthorizationURL: %v", err)
	}
	if !strings.Contains(got, "scope=snsapi_userinfo") {
		t.Fatalf("official url = %s", got)
	}

	if _, err := driver.AuthorizationURL(context.Background(), authn.RedirectRequest{
		Provider: authn.Provider{Channel: ChannelMiniProgram, Config: json.RawMessage(`{"app_id":"wx-mini"}`)},
	}); !errors.Is(err, authn.ErrUnsupported) {
		t.Fatalf("mini program redirect err = %v", err)
	}
}

func TestExchangeWebCodeAndAliases(t *testing.T) {
	var gotQuery url.Values
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.Query()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"access-secret","openid":"openid-web","unionid":"unionid-1","scope":"snsapi_login","errcode":0}`))
	}))
	defer server.Close()
	driver := New(server.Client())
	provider := authn.Provider{
		ID: "provider-1", Key: "wechat-web", Channel: ChannelWebQR,
		IdentitySpace: "wechat-open-platform-main",
		Config:        json.RawMessage(`{"app_id":"wx-test","oauth_token_url":"` + server.URL + `"}`),
		Secrets:       map[string]string{"app_secret": "secret-value"},
	}
	identity, err := driver.ExchangeCode(context.Background(), authn.CodeExchangeRequest{Provider: provider, Code: "code-1"})
	if err != nil {
		t.Fatalf("ExchangeCode: %v", err)
	}
	if gotQuery.Get("appid") != "wx-test" || gotQuery.Get("secret") != "secret-value" || gotQuery.Get("code") != "code-1" {
		t.Fatalf("query = %v", gotQuery)
	}
	if identity.Subject != "openid-web" || identity.ProviderKey != "wechat-web" || identity.Channel != ChannelWebQR {
		t.Fatalf("identity = %+v", identity)
	}
	if len(identity.Aliases) != 2 || identity.Aliases[1].Type != "unionid" || identity.Aliases[1].Namespace != "wechat-open-platform-main" {
		t.Fatalf("aliases = %+v", identity.Aliases)
	}
	if _, leaked := identity.Claims["access_token"]; leaked {
		t.Fatal("access token must not be returned as a claim")
	}
}

func TestExchangeMiniProgramCode(t *testing.T) {
	var gotURL string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotURL = r.URL.String()
		_, _ = w.Write([]byte(`{"openid":"openid-mini","unionid":"unionid-1","session_key":"session-secret"}`))
	}))
	defer server.Close()
	driver := New(server.Client())
	provider := authn.Provider{
		ID: "provider-mini", Key: "wechat-mini", Channel: ChannelMiniProgram,
		Config:  json.RawMessage(`{"app_id":"wx-mini","jscode2session_url":"` + server.URL + `"}`),
		Secrets: map[string]string{"app_secret": "secret-value"},
	}
	identity, err := driver.ExchangeCode(context.Background(), authn.CodeExchangeRequest{Provider: provider, Code: "code-mini"})
	if err != nil {
		t.Fatalf("ExchangeCode: %v", err)
	}
	if !strings.Contains(gotURL, "js_code=code-mini") || !strings.Contains(gotURL, "appid=wx-mini") {
		t.Fatalf("url = %s", gotURL)
	}
	if identity.Channel != ChannelMiniProgram || identity.Subject != "openid-mini" {
		t.Fatalf("identity = %+v", identity)
	}
}

func TestExchangeErrorResponse(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"errcode":40029,"errmsg":"invalid code"}`))
	}))
	defer server.Close()
	driver := New(server.Client())
	provider := authn.Provider{
		Channel: ChannelMobileApp,
		Config:  json.RawMessage(`{"app_id":"wx-app","oauth_token_url":"` + server.URL + `"}`),
		Secrets: map[string]string{"app_secret": "secret"},
	}
	if _, err := driver.ExchangeCode(context.Background(), authn.CodeExchangeRequest{Provider: provider, Code: "bad"}); !errors.Is(err, authn.ErrInvalidCredentials) {
		t.Fatalf("error = %v", err)
	}
}
