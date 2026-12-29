// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: identity/infra/authn/sms HTTP 网关发送器测试
// +----------------------------------------------------------------------
package sms

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/darkerjoe/lioniam/identity/authn"
)

func TestHTTPSender(t *testing.T) {
	var body string
	var authorization string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("request method=%s content-type=%s", r.Method, r.Header.Get("Content-Type"))
		}
		authorization = r.Header.Get("X-SMS-Key")
		data, _ := io.ReadAll(r.Body)
		body = string(data)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	sender := NewHTTPSender(server.Client())
	provider := authn.Provider{
		Key: "sms-global", Method: authn.MethodSMS, Driver: authn.MethodSMS,
		Config:  []byte(`{"endpoint":"` + server.URL + `","auth_header":"X-SMS-Key","auth_scheme":"Token"}`),
		Secrets: map[string]string{"api_key": "secret"},
	}
	if err := sender.Send(context.Background(), provider, "+8613800138000", "123456"); err != nil {
		t.Fatalf("Send: %v", err)
	}
	if authorization != "Token secret" || body == "" {
		t.Fatalf("authorization=%q body=%q", authorization, body)
	}
	if err := sender.Send(context.Background(), authn.Provider{Config: []byte(`{}`)}, "+8613800138000", "123456"); err == nil {
		t.Fatal("missing endpoint must fail")
	}
	if err := sender.Send(context.Background(), authn.Provider{Config: []byte(`not-json`)}, "+8613800138000", "123456"); err == nil {
		t.Fatal("invalid config must fail")
	}
	if err := sender.Send(context.Background(), authn.Provider{Config: []byte(`{"endpoint":"ftp://example.com"}`)}, "+8613800138000", "123456"); err == nil {
		t.Fatal("invalid scheme must fail")
	}
	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer failing.Close()
	if err := sender.Send(context.Background(), authn.Provider{
		Config: []byte(`{"endpoint":"` + failing.URL + `"}`),
	}, "+8613800138000", "123456"); err == nil {
		t.Fatal("gateway error must fail")
	}
}
